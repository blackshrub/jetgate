FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
WORKDIR /app
RUN npm init -y >/dev/null && npm install --silent --save-exact express@5.3.0 multer@2.5.0 express-xml-bodyparser@0.4.1
COPY app.js .
CMD ["node", "app.js"]
