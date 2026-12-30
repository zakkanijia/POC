FROM alpine:3.20

# The unchanged official v0.93.0 executable is supplied by prepare_image.py.
COPY statping /usr/local/bin/statping
RUN chmod 0755 /usr/local/bin/statping

WORKDIR /app
ENV IS_DOCKER=true \
    STATPING_DIR=/app \
    PORT=8080 \
    BASE_PATH="" \
    SAMPLE_DATA=false \
    ALLOW_REPORTS=false \
    DISABLE_COLORS=true
VOLUME /app
EXPOSE 8080
CMD ["statping"]
