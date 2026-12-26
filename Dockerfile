FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
WORKDIR /opt/scanner
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir --no-compile --only-binary=:all: --disable-pip-version-check -r requirements.txt
COPY keshly_scanner/*.py ./keshly_scanner/
USER 18412:18412
CMD ["python", "-m", "keshly_scanner.service"]
