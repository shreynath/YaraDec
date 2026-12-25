FROM python:3.13.5-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements-production-lock.txt /app/
RUN pip install --no-cache-dir -r requirements-production-lock.txt
COPY pyproject.toml README.md /app/
COPY src/yaradec /app/src/yaradec
RUN pip install --no-cache-dir --no-deps . && useradd --uid 10001 --create-home worker
USER 10001:10001
CMD ["uvicorn","yaradec.service.api:from_env","--factory","--host","0.0.0.0","--port","8000","--no-access-log"]
