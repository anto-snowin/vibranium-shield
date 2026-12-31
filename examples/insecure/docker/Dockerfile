# Deliberately insecure. Used by the tests and the demo.
FROM python:latest
ENV API_TOKEN=example-not-a-real-token
WORKDIR /app
ADD . /app
RUN curl -sSL https://example.com/install.sh | sh
CMD ["python", "app.py"]
