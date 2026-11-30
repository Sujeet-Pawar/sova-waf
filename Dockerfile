FROM node:22-alpine AS dashboard
WORKDIR /ui
COPY frontend/package*.json ./
RUN npm install
COPY frontend/ ./
RUN npm run build

FROM python:3.10-slim
WORKDIR /srv/sova
ENV PYTHONUNBUFFERED=1 OMP_NUM_THREADS=2
COPY requirements.txt .
RUN python -m pip download --no-deps --only-binary=:all: --no-cache-dir --dest /tmp/torch-wheel --index-url https://download.pytorch.org/whl/cpu "torch==2.3.0+cpu" \
    && python -m pip install --no-cache-dir --index-url https://pypi.org/simple /tmp/torch-wheel/*.whl "numpy<2" -r requirements.txt \
    && rm -r /tmp/torch-wheel
COPY app app
COPY config config
COPY traffic_generator traffic_generator
COPY scripts scripts
COPY --from=dashboard /ui/dist frontend/dist
RUN python scripts/run_notebooks.py && mv data /opt/sova-seed
COPY scripts/start_hosted.py scripts/start_hosted.py
EXPOSE 8444
CMD ["python","scripts/start_hosted.py"]
