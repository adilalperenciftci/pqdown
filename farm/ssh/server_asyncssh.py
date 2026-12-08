"""An unauthenticated fixture for SSH key exchange measurement."""
import asyncio
import asyncssh


class KeyExchangeOnly(asyncssh.SSHServer):
    def begin_auth(self, username):
        return False


async def main():
    key = asyncssh.generate_private_key("ssh-ed25519")
    await asyncssh.create_server(
        KeyExchangeOnly,
        "0.0.0.0",
        2222,
        server_host_keys=[key],
        kex_algs=["curve25519-sha256"],
    )
    await asyncio.Future()


asyncio.run(main())
