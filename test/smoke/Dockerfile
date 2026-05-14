FROM alpine:3.19

RUN apk add --no-cache curl \
    && addgroup -S smoketest \
    && adduser -S -G smoketest smoketest

COPY smoke-test.sh smoke-test.sh
RUN chmod +x smoke-test.sh

USER smoketest

CMD ["sh", "smoke-test.sh", "http://app:3000"]