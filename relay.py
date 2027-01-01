"""Relay for Guess Puzzle: makes room IDs and passes messages between players.
The game itself still runs on the room creator's computer. Run with: python relay.py"""
import asyncio, base64, hashlib, json, os, secrets, struct

PORT = int(os.environ.get("PORT", 8765))
MAX_PLAYERS, MAX_ROOMS, MAX_MESSAGE = 12, 200, 65536
LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O or 1/I mix-ups
TEXT, BINARY, CLOSE, PING, PONG = 1, 2, 8, 9, 10
rooms = {}


def send(writer, data, opcode):
    if writer.is_closing():
        return
    size = len(data)
    if size < 126:
        head = bytes([0x80 | opcode, size])
    elif size < 65536:
        head = bytes([0x80 | opcode, 126]) + struct.pack(">H", size)
    else:
        head = bytes([0x80 | opcode, 127]) + struct.pack(">Q", size)
    writer.write(head + data)


def tell(writer, **message):
    send(writer, json.dumps(message).encode(), TEXT)


async def receive(reader):
    first, second = await reader.readexactly(2)
    size = second & 0x7F
    if size == 126:
        size = struct.unpack(">H", await reader.readexactly(2))[0]
    elif size == 127:
        size = struct.unpack(">Q", await reader.readexactly(8))[0]
    if size > MAX_MESSAGE or not first & 0x80 or not second & 0x80:
        raise ValueError("bad frame")
    mask = await reader.readexactly(4)
    data = await reader.readexactly(size)
    return first & 0x0F, bytes(b ^ mask[i % 4] for i, b in enumerate(data))


def enter(hello, writer):
    password = str(hello.get("password", ""))
    if not password:
        raise ValueError("Enter a password.")
    if hello["op"] == "create":
        if len(rooms) >= MAX_ROOMS:
            raise ValueError("The server is full. Try again later.")
        code = ""
        while not code or code in rooms:
            code = "".join(secrets.choice(LETTERS) for _ in range(6))
        rooms[code] = {"password": password, "members": {1: writer}, "next": 2, "locked": False}
        return code, 1
    code = str(hello.get("room", "")).strip().upper()
    room = rooms.get(code)
    if room is None:
        raise ValueError("No room with that ID.")
    if not secrets.compare_digest(room["password"].encode(), password.encode()):
        raise ValueError("Wrong password.")
    if room["locked"]:
        raise ValueError("That game has already started.")
    if len(room["members"]) >= MAX_PLAYERS:
        raise ValueError("The room is full.")
    my_id = room["next"]
    room["next"] += 1
    room["members"][my_id] = writer
    tell(room["members"][1], op="peer_joined", id=my_id, name=str(hello.get("name", "Player"))[:14])
    return code, my_id


def forward(code, my_id, data):
    room = rooms.get(code)
    if room is None or len(data) < 5:
        return
    to = struct.unpack_from("<I", data)[0] if my_id == 1 else 1  # players only talk to the creator
    packet = struct.pack("<I", my_id) + data[4:]
    for player_id, writer in room["members"].items():
        if player_id != my_id and to in (0, player_id):
            send(writer, packet, BINARY)


def leave(code, my_id):
    room = rooms.get(code)
    if room is None or room["members"].pop(my_id, None) is None:
        return
    if my_id == 1:  # the creator left, so the room ends
        del rooms[code]
        for writer in room["members"].values():
            tell(writer, op="closed")
    else:
        tell(room["members"][1], op="peer_left", id=my_id)


async def keep_alive(writer):
    while not writer.is_closing():
        await asyncio.sleep(20)
        send(writer, b"", PING)


async def handle(reader, writer):
    code, my_id, pinger = None, 0, None
    try:
        request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        lines = request.decode("latin-1").split("\r\n")[1:]
        headers = {k.lower(): v.strip() for k, _, v in (line.partition(":") for line in lines)}
        key = headers.get("sec-websocket-key")
        if key is None:  # a browser or the host's health check
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nRelay is running.")
            return
        digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + base64.b64encode(digest) + b"\r\n\r\n")
        pinger = asyncio.create_task(keep_alive(writer))
        while True:
            opcode, data = await asyncio.wait_for(receive(reader), 60)
            if opcode == CLOSE:
                break
            if opcode == PING:
                send(writer, data, PONG)
            elif opcode == BINARY and my_id:
                forward(code, my_id, data)
            elif opcode == TEXT:
                message = json.loads(data)
                if not my_id and message.get("op") in ("create", "join"):
                    try:
                        code, my_id = enter(message, writer)
                        tell(writer, op="joined", room=code, id=my_id)
                    except ValueError as error:
                        await asyncio.sleep(1)  # slows down password guessing
                        tell(writer, op="error", message=str(error))
                elif my_id == 1 and message.get("op") == "lock":
                    rooms[code]["locked"] = bool(message.get("locked"))
    except (ValueError, AttributeError, KeyError, OSError, EOFError, asyncio.TimeoutError, asyncio.LimitOverrunError):
        pass
    finally:
        if pinger:
            pinger.cancel()
        leave(code, my_id)
        writer.close()


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", PORT)
    print(f"Relay running on port {PORT}", flush=True)
    async with server:
        await server.serve_forever()


asyncio.run(main())
