FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m venv /opt/vshield && /opt/vshield/bin/pip install --no-cache-dir .

FROM python:3.12-slim
COPY --from=build /opt/vshield /opt/vshield
RUN mkdir /data && chown 10001:10001 /data
ENV PATH="/opt/vshield/bin:$PATH" VSHIELD_DB=/data/lineage.db PYTHONUNBUFFERED=1
VOLUME /data
WORKDIR /data
USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["vshield"]
# Needs VSHIELD_API_TOKEN, because it listens on every interface.
CMD ["serve", "--host", "0.0.0.0"]
