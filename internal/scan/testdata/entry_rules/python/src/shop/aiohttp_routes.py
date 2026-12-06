import hashlib


async def checksum(request):
    return hashlib.blake2b(b"aiohttp add_get").hexdigest()


def setup_routes(app):
    app.router.add_get("/checksum", checksum)
