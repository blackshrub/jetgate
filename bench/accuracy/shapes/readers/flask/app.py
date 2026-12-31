"""Answers with all texts that Flask, its JSON reader and lxml have found in the body."""

import flask
from flask import request
from lxml import etree

app = flask.Flask(__name__)


def texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from texts(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from texts(inner)


@app.post("/multipart")
def multipart():
    fields = [text for pair in request.form.items(multi=True) for text in pair]
    return flask.jsonify(fields + [text for name, file in request.files.items(multi=True) for text in (name, file.filename)])


@app.post("/json")
def json():
    return flask.jsonify(list(texts(request.get_json())))


@app.post("/xml")
def xml():
    found = []
    for element in etree.fromstring(request.get_data()).iter(etree.Element):
        found += [element.tag, element.xpath("string()"), *(text for pair in element.attrib.items() for text in pair)]
    return flask.jsonify(found)
