// Sends one body with axios: send.js FORMAT TEXT DOCUMENT.
const axios = require("axios");
const [format, text, document] = process.argv.slice(2);
const form = new FormData();
form.append("name", "lamp");
form.append("comment", text);
form.append("file", new File(["two lamps\n"], "notes.txt", { type: "text/plain" }));
const body = { multipart: form, json: { name: "lamp", comment: text }, xml: document }[format];
axios.post(`http://target:8000/${format}`, body, format === "xml" ? { headers: { "Content-Type": "application/xml" } } : {});
