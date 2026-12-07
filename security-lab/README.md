# Local ARTEX lab for Swinventory

This lab builds ARTEX from the pinned source checkout at commit `310fbb5789331ea8208c864dcd880dfed2d8dfdf` and runs it beside a disposable Swinventory instance. It does not use the production database, host inventory, or credentials.

The ARTEX checkout is intentionally excluded from this repository. Before building, place the source at `security-lab/artex-ko` and check out the pinned commit above.

The `lab` and `artex_store` Docker networks are internal-only. ARTEX, Swinventory, and PostgreSQL have no Internet egress. A small fixed-route Nginx gateway is the only service attached to an egress-capable network; it publishes only the ARTEX UI and Swinventory target on `127.0.0.1` and has no user-controlled upstream. ARTEX runs as an unprivileged user with a read-only root filesystem, dropped Linux capabilities, no-new-privileges, and resource limits. The lab target contains an empty SQLite database and a newly generated lab admin account.

## Start

The ignored `.env` file has been generated locally. To recreate it, copy `.env.example` to `.env` and replace every placeholder with a different random value.

From this directory run:

~~~sh
docker compose up -d --build
~~~

Open ARTEX at `http://127.0.0.1:18787` and Swinventory at `http://127.0.0.1:18000`. ARTEX login username is `ARTEX`; the generated password is in `.env`. The disposable Swinventory username is `lab-admin`; its generated password is also in `.env`.

If creating a task after the LLM is configured, the target address from inside ARTEX is `http://swinventory:8000`. Keep the target in this lab network.

## LLM status

ARTEX is configured for `deepseek-v4.1-flash:cloud` through the local Ollama OpenAI-compatible API. `ollama-bridge` is attached only to the internal `lab` network and reaches Ollama through a Unix socket; it has no published host port. ARTEX itself has no Internet egress. The host Ollama server contacts Ollama Cloud for inference, so prompts and target details are sent to that service. Use only the disposable lab data here.

The `OPENAI_API_KEY=ollama` value is a local placeholder required by ARTEX's OpenAI-compatible provider; Ollama ignores it. It is not an OpenAI API key. Keep the host Ollama server running on `127.0.0.1:11434` and the local socket forwarder active while the lab is running.

This setup starts the lab only. It does not launch an ARTEX task or send probes to Swinventory.

## Stop

~~~sh
docker compose down
~~~

The named volumes remain so the lab can be resumed. Do not attach production data or secrets to these containers.
