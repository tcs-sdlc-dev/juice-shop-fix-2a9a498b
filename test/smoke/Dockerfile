FROM alpine:3.20

RUN apk add --no-cache curl \
    && adduser -D -u 10001 smoketest

COPY --chown=smoketest:smoketest smoke-test.sh smoke-test.sh
RUN chmod +x smoke-test.sh

USER smoketest

CMD ["sh", "smoke-test.sh", "http://app:3000"]
