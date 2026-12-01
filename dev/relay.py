#!/usr/bin/env python3
"""Passes TCP connections on: relay.py LISTEN_PORT TARGET_HOST TARGET_PORT.

Only for the demo, to open one of its services in a browser on this machine.
A real installation is reached through the edge, by hostname.
"""
import asyncio
import sys


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def main():
    port, host, target = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])

    async def serve(reader, writer):
        try:
            there_reader, there_writer = await asyncio.open_connection(host, target)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pipe(reader, there_writer), pipe(there_reader, writer))

    server = await asyncio.start_server(serve, "0.0.0.0", port)
    async with server:
        await server.serve_forever()


asyncio.run(main())
