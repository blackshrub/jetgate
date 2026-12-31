// Answers with all texts that Express, multer and xml2js have found in the body.
const express = require("express");
const multer = require("multer");
const xml = require("express-xml-bodyparser");

function texts(value, found = []) {
  if (typeof value === "string") found.push(value);
  else if (value && typeof value === "object") {
    for (const key of Object.keys(value)) {
      if (!Array.isArray(value)) found.push(key);
      texts(value[key], found);
    }
  }
  return found;
}

const app = express();
app.post("/multipart", multer().any(), (request, response) => {
  const files = (request.files ?? []).flatMap((file) => [file.fieldname, file.originalname]);
  response.json([...texts(request.body), ...files]);
});
app.post("/json", express.json(), (request, response) => response.json(texts(request.body)));
app.post("/xml", xml(), (request, response) => response.json(texts(request.body)));
app.listen(8000);
