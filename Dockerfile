FROM python:3.12-slim
WORKDIR /app
ARG REQUIREMENTS=requirements.txt
COPY requirements*.txt ./
RUN pip install --no-cache-dir -r ${REQUIREMENTS}
COPY src /app/src
COPY test /app/test
COPY pytest.ini /app/
ENV PYTHONPATH=/app/src
RUN useradd --uid 10001 --create-home agent && mkdir /data /artifacts && chown agent /data /artifacts
USER agent
CMD ["python", "src/mcp_server.py"]