FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py solana_lab.py client.py prepared_tx.json ./
ENV API_ROLE=normal
ENV LOG_FILE=/app/state/requests.log
ENV ATTACKER_EVENTS_FILE=/app/state/attacker-events.log
VOLUME ["/app/state"]
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
