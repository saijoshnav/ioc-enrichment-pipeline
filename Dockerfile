FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY iocpipe ./iocpipe
RUN pip install --no-cache-dir . && useradd -m iocpipe && mkdir -p /app/out && chown iocpipe /app/out
USER iocpipe

ENTRYPOINT ["iocpipe"]
CMD ["--help"]
