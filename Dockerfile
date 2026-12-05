FROM python:3.11.11-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src
COPY tests /app/tests
COPY Makefile /app/Makefile
COPY README.md /app/README.md
COPY SUBMISSION.md /app/SUBMISSION.md

CMD ["python", "-m", "src.cli", "run"]
