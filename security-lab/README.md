# Local ARTEX lab for Swinventory

This lab builds ARTEX from the pinned source checkout at commit `310fbb5789331ea8208c864dcd880dfed2d8dfdf` and runs it beside a disposable Swinventory instance. It does not use the production database, host inventory, or credentials.

The ARTEX checkout is intentionally excluded from this repository. Before building, place the source at `security-lab/artex-ko` and check out the pinned commit above.

The `lab` and `artex_store` Docker networks are internal-only. ARTEX, Swinventory, and PostgreSQL have no Internet egress. Two small fixed-route Nginx proxies are the only services attached to egress-capable networks, and neither has a user-controlled upstream: `gateway` publishes only the ARTEX UI and the Swinventory target on `127.0.0.1`, and `ollama-bridge` forwards only `/v1/` to the Ollama host. ARTEX runs as an unprivileged user with a read-only root filesystem, dropped Linux capabilities, no-new-privileges, and resource limits. The lab target contains an empty SQLite database and a newly generated lab admin account.

## Start

Copy `.env.example` to `.env` and replace every placeholder with a different random value. ARTEX also reads its signing key from `data/jwt.key`; create that file before the first start, because Docker otherwise makes a directory with that name. Git ignores both.

From this directory run:

~~~sh
docker compose up -d --build
~~~

Open ARTEX at `http://127.0.0.1:18787` and Swinventory at `http://127.0.0.1:18000`. ARTEX login username is `ARTEX`; `compose.yaml` does not pass `ARTEX_ADMIN_PASSWORD` to the container, so use the password that ARTEX sets on its first start. The disposable Swinventory username is `lab-admin`; its password is in `.env` and must be changed at the first login.

If creating a task after the LLM is configured, the target address from inside ARTEX is `http://swinventory:8000`. Keep the target in this lab network.

## LLM status

ARTEX is configured for `deepseek-v4.1-flash:cloud` through the local Ollama OpenAI-compatible API. `ollama-bridge` is attached to the internal `lab` network and to `model_egress`, and forwards to the Ollama address written in `ollama-bridge.conf` (`192.168.50.234:8087`). Change both occurrences of that address to your own Ollama host. The bridge has no published host port. ARTEX itself has no Internet egress. The host Ollama server contacts Ollama Cloud for inference, so prompts and target details are sent to that service. Use only the disposable lab data here.

The `OPENAI_API_KEY=ollama` value is a local placeholder required by ARTEX's OpenAI-compatible provider; Ollama ignores it. It is not an OpenAI API key. Keep Ollama reachable at the address in `ollama-bridge.conf` while the lab is running.

This setup starts the lab only. It does not launch an ARTEX task or send probes to Swinventory.

## Stop

~~~sh
docker compose down
~~~

The named volumes remain so the lab can be resumed. Do not attach production data or secrets to these containers.
