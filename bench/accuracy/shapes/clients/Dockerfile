FROM maven:3.9-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320 AS okhttp
WORKDIR /app
COPY pom.xml Send.java ./
RUN mvn -q -B dependency:copy-dependencies -DoutputDirectory=lib && javac -cp 'lib/*' -d classes Send.java
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS axios
WORKDIR /app
RUN npm init -y >/dev/null && npm install --silent --save-exact axios@1.23.0
FROM mcr.microsoft.com/playwright/python:v1.57.0-noble@sha256:3de745b23fc4b33fccbcb3f592ee52dd5c80ce79f19f839c825ce23364e403c1
RUN apt-get update -qq && apt-get install -y -qq curl >/dev/null && pip install --no-cache-dir --break-system-packages -q playwright==1.57.0 requests==2.32.5
WORKDIR /app
COPY --from=okhttp /opt/java/openjdk /opt/java
COPY --from=okhttp /app/lib lib
COPY --from=okhttp /app/classes classes
COPY --from=axios /usr/local/bin/node /usr/local/bin/node
COPY --from=axios /app/node_modules node_modules
COPY capture.py send.js ./
CMD ["python3", "capture.py"]
