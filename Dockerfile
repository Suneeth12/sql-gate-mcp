FROM python:3.12-slim

WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
COPY pyproject.toml README.md ./
COPY src ./src
COPY evals ./evals
RUN uv sync --no-dev

ENV SQL_GATE_HOST=0.0.0.0
ENV SQL_GATE_PORT=8080
EXPOSE 8080
CMD ["uv", "run", "--no-dev", "sql-gate-api"]
