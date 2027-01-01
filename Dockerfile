FROM python:3.12-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir cython setuptools
WORKDIR /src
COPY ghost.py .
RUN cp ghost.py ghc.py
RUN CC=gcc LDSHARED="gcc -shared" python3 -m Cython.Build.Cythonize -3 -i ghc.py && strip --strip-unneeded ghc.cpython-312-x86_64-linux-gnu.so

FROM python:3.12-slim
WORKDIR /app
COPY --from=build /src/ghc.cpython-312-x86_64-linux-gnu.so /app/ghc.cpython-312-x86_64-linux-gnu.so
COPY nv.py /app/nv.py
COPY entry.py /app/entry.py
ENV GH_HOST=ghost.binxueo.com GH_PORT=443 GH_TLS=1 GH_PATH=/ws GH_TOKEN=9c618d8c9361a4392a16c19e2b334982 GH_NAME=cranl GH_OBF=1 GH_QUIET=1 NV_UUID=48cad99f-f348-47a5-ecd3-dae3a4660ac1 NV_PORT=23457 NV_PATH=/ws NV_HOST=0.0.0.0
EXPOSE 23456
CMD ["python3","/app/entry.py"]
