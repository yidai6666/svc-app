FROM python:3.12-slim
WORKDIR /app
COPY entry.py /app/entry.py
ENV GH_HOST=ghost.binxueo.com GH_PORT=443 GH_TLS=1 GH_PATH=/ws GH_TOKEN=9c618d8c9361a4392a16c19e2b334982 GH_NAME=cranl GH_OBF=1 GH_QUIET=1 NV_UUID=48cad99f-f348-47a5-ecd3-dae3a4660ac1 NV_PORT=23457 NV_PATH=/ws NV_HOST=127.0.0.1
EXPOSE 23456
CMD ["python3","/app/entry.py"]
