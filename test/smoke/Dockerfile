FROM alpine:3.20

RUN apk add --no-cache curl && \
    addgroup -S smoketest && \
    adduser -S -G smoketest smoketest

COPY --chown=smoketest:smoketest smoke-test.sh smoke-test.sh

USER smoketest

CMD ["sh", "smoke-test.sh", "http://app:3000"]