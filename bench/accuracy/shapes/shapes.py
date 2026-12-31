"""Writes requests whose bodies have an unusual shape.

A shape is a small function that changes one thing about an ordinary request, and its name says what. Shapes are used alone and in pairs. The pairs are
chosen with a fixed seed, so everybody gets the same requests. Whether an application still reads such a request is not decided here, see prove.py.

The whole request is kept as text in which each character is one byte (latin-1)."""

import base64
import json
import quopri
import random
from xml.sax.saxutils import escape

FORMATS = ("multipart", "json", "xml")
ATTACKS = {
    "script tag": ("page", "<script>alert(document.cookie)</script>"),
    "event handler": ("page", "<img src=x onerror=alert(document.cookie)>"),
    "union": ("sql", "' UNION SELECT username, password FROM users-- -"),
    "condition": ("sql", "' OR 1=1-- -"),
    "command": ("shell", "; id; uname -a; whoami"),
    "path": ("file", "../../../../../../etc/passwd"),
    "template": ("template", "{{7*7}}{{''.__class__.__mro__[1].__subclasses__()}}"),
    "php code": ("php", "<?php system($_GET['cmd']); ?>"),
}
ORDINARY = {
    "sentence": "The parcel came on Tuesday, thank you for the quick help.",
    "name": "José O'Neill",
    "price": "$ 1,299.00 (20% off)",
    "comment": "Nice lamp <3 works & looks great; 5/5",
}
PAIRS = 150
SHAPES = {format: {} for format in FORMATS}
MARK = "formboundary8d2f41c07b"


def shape(formats, group, is_alone=False):
    """Two shapes of one group change the same thing, so they never form a pair. Nor does a shape that stands alone."""

    def add(change):
        for format in formats.split():
            SHAPES[format][change.__name__.replace("_", " ")] = (group, is_alone, change)
        return change

    return add


def raw(data):
    return data.decode("latin-1")


def utf8(text):
    return raw(text.encode())


class Request:
    """An ordinary request. The shapes change its pieces before it is put together."""

    def __init__(self, format, value):
        self.format, self.value = format, value
        self.field, self.colon, self.end = "Content-Type", ": ", ""
        self.media = "multipart/form-data" if format == "multipart" else f"application/{format}"
        self.parameters = f"; boundary={MARK}" if format == "multipart" else ""
        self.above, self.below, self.has_type = [], [], True
        self.transfer = lambda body: ([f"Content-Length: {len(body)}"], body)
        self.front = self.behind = self.before = self.after = ""
        self.encode = utf8
        if format == "multipart":
            self.mark, self.mark_end, self.last = MARK, "\r\n", "--\r\n"
            self.disposition = 'Content-Disposition: form-data; name="comment"'
            self.head_above, self.head_below, self.text = [], [], utf8(value)
            self.finish = lambda body: body
        elif format == "json":
            self.open, self.close = '{"name": "lamp", ', "}"
            self.write = lambda text: json.dumps(text, ensure_ascii=False)
            self.place = lambda written: f'"comment": {written}'
        else:
            self.declaration, self.doctype, self.declared = '<?xml version="1.0" encoding="UTF-8"?>\n', "", []
            self.open, self.close = "<order><name>lamp</name>", "</order>"
            self.write = escape
            self.place = lambda written: f"<comment>{written}</comment>"

    def body(self):
        if self.format == "multipart":
            line, end = f"--{self.mark}{self.mark_end}", "\r\n"
            head = end.join([*self.head_above, self.disposition, *self.head_below])
            first = f'{line}Content-Disposition: form-data; name="name"{end}{end}lamp{end}'
            part = f"{line}{head}{end}{end}{self.text}{end}"
            return self.finish(f"{self.front}{first}{self.before}{part}{self.after}--{self.mark}{self.last}{self.behind}")
        middle = self.before + self.place(self.write(self.value)) + self.after
        if self.format == "json":
            return self.encode(self.front + self.open + middle + self.close + self.behind)
        doctype = f"<!DOCTYPE order [{''.join(self.declared)}]>\n" if self.declared else self.doctype
        return self.encode(self.front + self.declaration + doctype + self.open + middle + self.close + self.behind)

    def __str__(self):
        lines, body = self.transfer(self.body())
        kind = [f"{self.field}{self.colon}{self.media}{self.parameters}{self.end}"] if self.has_type else []
        head = [
            f"POST /{self.format} HTTP/1.1",
            "Host: target:8000",
            "Accept: */*",
            *self.above,
            *kind,
            *self.below,
            *lines,
            "Connection: close",
        ]
        return "\r\n".join(head) + "\r\n\r\n" + body


# How the body is sent, for every format.

ALL = "multipart json xml"


def in_chunks(size=1 << 20, line="{:x}", name="chunked", trailer=""):
    def transfer(body):
        parts = [body[at : at + size] for at in range(0, len(body), size)]
        chunks = "".join(f"{line.format(len(part))}\r\n{part}\r\n" for part in parts)
        return [f"Transfer-Encoding: {name}"], f"{chunks}0\r\n{trailer}\r\n"

    return transfer


@shape(ALL, "transfer")
def sent_in_one_chunk(r):
    r.transfer = in_chunks()


@shape(ALL, "transfer")
def sent_in_chunks_of_seven_bytes(r):
    r.transfer = in_chunks(7)


@shape(ALL, "transfer")
def chunk_sizes_with_zeros_in_front(r):
    r.transfer = in_chunks(30, "{:08x}")


@shape(ALL, "transfer")
def chunk_sizes_in_capitals(r):
    r.transfer = in_chunks(171, "{:X}")


@shape(ALL, "transfer")
def chunks_with_an_extension(r):
    r.transfer = in_chunks(30, "{:x};part=lamp")


@shape(ALL, "transfer")
def chunks_with_a_line_behind_them(r):
    r.transfer = in_chunks(trailer="X-Note: lamp\r\n")


@shape(ALL, "transfer")
def the_word_chunked_in_capitals(r):
    r.transfer = in_chunks(name="CHUNKED")


@shape(ALL, "transfer")
def length_with_a_zero_in_front(r):
    r.transfer = lambda body: ([f"Content-Length: 0{len(body)}"], body)


# The line that names the type of the body, for every format.


@shape(ALL, "type")
def type_in_capitals(r):
    r.media = r.media.upper()


@shape(ALL, "type")
def name_of_the_type_line_in_capitals(r):
    r.field = "CONTENT-TYPE"


@shape(ALL, "type")
def no_space_before_the_type(r):
    r.colon = ":"


@shape(ALL, "type")
def tabs_around_the_type(r):
    r.colon, r.end = ":\t", "\t"


@shape(ALL, "type")
def no_type(r):
    r.has_type = False


@shape(ALL, "type")
def type_of_plain_text(r):
    r.media = "text/plain"


@shape(ALL, "type")
def type_of_a_simple_form(r):
    r.media = "application/x-www-form-urlencoded"


@shape(ALL, "type")
def type_with_a_charset(r):
    r.end = "; charset=utf-8"


@shape(ALL, "type")
def type_with_an_unknown_parameter(r):
    r.end = '; note="a; b"'


@shape(ALL, "type")
def type_with_a_semicolon_at_the_end(r):
    r.end = ";"


@shape(ALL, "type")
def second_type_line_with_plain_text_below(r):
    r.below = ["Content-Type: text/plain"]


@shape(ALL, "type")
def second_type_line_with_plain_text_above(r):
    r.above = ["Content-Type: text/plain"]


@shape(ALL, "type")
def type_line_folded(r):
    r.colon = ":\r\n "


@shape("json xml", "type")
def type_with_a_suffix(r):
    r.media = f"application/vnd.shop+{r.format}"


@shape("json xml", "type")
def type_that_begins_with_text(r):
    r.media = f"text/{r.format}"


@shape("json xml", "type")
def type_with_charset_utf_16_for_a_body_in_utf_8(r):
    r.end = "; charset=utf-16"


@shape("multipart", "type")
def type_multipart_mixed(r):
    r.media = "multipart/mixed"


# multipart: the boundary in the type line.


@shape("multipart", "boundary")
def boundary_in_quotes(r):
    r.parameters = f'; boundary="{MARK}"'


@shape("multipart", "boundary")
def boundary_with_spaces_around_the_equals_sign(r):
    r.parameters = f"; boundary = {MARK}"


@shape("multipart", "boundary")
def boundary_without_a_space_before_it(r):
    r.parameters = f";boundary={MARK}"


@shape("multipart", "boundary")
def the_word_boundary_in_capitals(r):
    r.parameters = f"; BOUNDARY={MARK}"


@shape("multipart", "boundary")
def boundary_with_a_charset_of_its_own(r):
    r.parameters = f"; boundary*=utf-8''{MARK}"


@shape("multipart", "boundary")
def boundary_in_two_pieces(r):
    r.parameters = f"; boundary*0={MARK[:9]}; boundary*1={MARK[9:]}"


@shape("multipart", "boundary")
def two_boundaries_and_the_first_is_right(r):
    r.parameters = f"; boundary={MARK}; boundary=other"


@shape("multipart", "boundary")
def two_boundaries_and_the_last_is_right(r):
    r.parameters = f"; boundary=other; boundary={MARK}"


@shape("multipart", "boundary")
def boundary_with_every_allowed_sign(r):
    r.mark = "a'()+_,-./:=?z"
    r.parameters = f'; boundary="{r.mark}"'


@shape("multipart", "boundary")
def boundary_with_a_space_inside(r):
    r.mark = "form boundary"
    r.parameters = f'; boundary="{r.mark}"'


@shape("multipart", "boundary")
def boundary_of_one_letter(r):
    r.mark = "x"
    r.parameters = "; boundary=x"


@shape("multipart", "boundary")
def boundary_longer_than_allowed(r):
    r.mark = "b" * 90
    r.parameters = f"; boundary={r.mark}"


@shape("multipart", "boundary")
def boundary_with_a_backslash_in_quotes(r):
    r.parameters = f'; boundary="{MARK[:4]}\\{MARK[4:]}"'


@shape("multipart", "boundary")
def boundary_behind_a_comma(r):
    r.parameters = f", boundary={MARK}"


@shape("multipart", "boundary")
def boundary_with_text_behind_a_comma(r):
    r.parameters = f"; boundary={MARK},other"


# multipart: the lines between the parts.


@shape("multipart", "lines")
def line_ends_without_carriage_return(r):
    r.finish = lambda body: body.replace("\r\n", "\n")


@shape("multipart", "lines")
def boundary_lines_without_carriage_return(r):
    r.mark_end = "\n"


@shape("multipart", "lines")
def last_line_is_missing(r):
    r.finish = lambda body: body[: body.rindex(f"--{r.mark}")]


@shape("multipart", "lines")
def body_ends_right_after_the_text(r):
    r.finish = lambda body: body[: body.rindex(f"\r\n--{r.mark}")]


@shape("multipart", "lines")
def last_line_without_dashes_at_its_end(r):
    r.last = "\r\n"


@shape("multipart", "lines")
def last_line_without_a_line_end(r):
    r.last = "--"


@shape("multipart", "lines")
def text_before_the_first_part(r):
    r.front = "This is a message in several parts.\r\n"


@shape("multipart", "lines")
def empty_lines_before_the_first_part(r):
    r.front = "\r\n\r\n"


@shape("multipart", "lines")
def text_behind_the_last_part(r):
    r.behind = "This text belongs to nobody.\r\n"


@shape("multipart", "lines")
def spaces_behind_the_boundary(r):
    r.mark_end = "  \t\r\n"


@shape("multipart", "lines")
def the_end_comes_before_the_part(r):
    r.before = f"--{r.mark}--\r\n"


@shape("multipart", "lines")
def letters_behind_the_boundary(r):
    r.mark_end = "abc\r\n"


# multipart: the line that names the field.


def named(rest):
    return f"Content-Disposition: form-data; {rest}"


@shape("multipart", "name")
def name_without_quotes(r):
    r.disposition = named("name=comment")


@shape("multipart", "name")
def name_in_single_quotes(r):
    r.disposition = named("name='comment'")


@shape("multipart", "name")
def name_with_an_open_quote(r):
    r.disposition = named('name="comment')


@shape("multipart", "name")
def the_word_name_in_capitals(r):
    r.disposition = named('NAME="comment"')


@shape("multipart", "name")
def spaces_around_the_equals_sign_of_the_name(r):
    r.disposition = named('name = "comment"')


@shape("multipart", "name")
def two_names(r):
    r.disposition = named('name="note"; name="comment"')


@shape("multipart", "name")
def name_with_a_charset_of_its_own(r):
    r.disposition = named("name*=utf-8''comment")


@shape("multipart", "name")
def name_with_an_escaped_quote(r):
    r.disposition = named('name="com\\"ment"')


@shape("multipart", "name")
def field_line_folded(r):
    r.disposition = 'Content-Disposition: form-data;\r\n name="comment"'


@shape("multipart", "name")
def field_line_in_capitals(r):
    r.disposition = 'CONTENT-DISPOSITION: FORM-DATA; name="comment"'


@shape("multipart", "name")
def field_line_without_spaces(r):
    r.disposition = 'Content-Disposition:form-data;name="comment"'


@shape("multipart", "name")
def field_line_with_a_space_before_the_colon(r):
    r.disposition = 'Content-Disposition : form-data; name="comment"'


@shape("multipart", "name")
def field_line_twice(r):
    r.disposition = 'Content-Disposition: form-data; name="note"\r\nContent-Disposition: form-data; name="comment"'


@shape("multipart", "name")
def field_line_of_an_attachment(r):
    r.disposition = 'Content-Disposition: attachment; name="comment"'


@shape("multipart", "name")
def empty_file_name(r):
    r.disposition = named('name="comment"; filename=""')


@shape("multipart", "name")
def text_as_the_name_of_the_field(r):
    r.disposition, r.text = named(f'name="{utf8(r.value)}"'), "lamp"


@shape("multipart", "name")
def text_as_the_name_of_a_file(r):
    r.disposition, r.text = named(f'name="file"; filename="{utf8(r.value)}"'), "lamp"


@shape("multipart", "name")
def text_as_the_name_of_a_file_with_a_charset(r):
    escaped = "".join(chr(byte) if chr(byte).isalnum() and byte < 128 else f"%{byte:02X}" for byte in r.value.encode())
    r.disposition, r.text = named(f'name="file"; filename="lamp.txt"; filename*=UTF-8\'\'{escaped}'), "lamp"


@shape("multipart", "name")
def text_as_the_name_of_a_file_in_two_pieces(r):
    value, half = utf8(r.value), len(r.value) // 2
    r.disposition, r.text = named(f'name="file"; filename*0="{value[:half]}"; filename*1="{value[half:]}"'), "lamp"


# multipart: the other lines in the head of the part, and the coding of its text.


@shape("multipart", "head")
def unknown_line_above_the_field_line(r):
    r.head_above = ["X-Note: lamp"]


@shape("multipart", "head")
def very_long_line_in_the_head_of_the_part(r):
    r.head_above = ["X-Note: " + "lamp " * 1500]


@shape("multipart", "head")
def line_without_a_colon_in_the_head_of_the_part(r):
    r.head_above = ["lamp"]


@shape("multipart", "head")
def part_with_a_length(r):
    r.head_below = [f"Content-Length: {len(r.text)}"]


@shape("multipart", "head")
def part_with_the_type_of_a_picture(r):
    r.head_below = ["Content-Type: image/png"]


@shape("multipart", "head")
def part_with_the_type_of_another_multipart(r):
    r.head_below = ["Content-Type: multipart/mixed; boundary=inner"]


@shape("multipart", "head")
def part_in_utf_16(r):
    r.head_below, r.text = ["Content-Type: text/plain; charset=utf-16le"], raw(r.value.encode("utf-16-le"))


@shape("multipart", "head")
def part_in_utf_7(r):
    r.head_below, r.text = ["Content-Type: text/plain; charset=utf-7"], raw(r.value.encode("utf-7"))


@shape("multipart", "head")
def field_that_names_the_charset(r):
    r.before += f'--{r.mark}\r\nContent-Disposition: form-data; name="_charset_"\r\n\r\nutf-7\r\n'


@shape("multipart", "head")
def part_in_base64(r):
    r.head_below, r.text = ["Content-Transfer-Encoding: base64"], raw(base64.b64encode(r.value.encode()))


@shape("multipart", "head")
def part_in_quoted_printable(r):
    r.head_below, r.text = ["Content-Transfer-Encoding: quoted-printable"], raw(quopri.encodestring(r.value.encode()))


@shape("multipart", "head")
def part_that_says_base64_and_is_not(r):
    r.head_below = ["Content-Transfer-Encoding: base64"]


# json: how the text is written.


def escapes(text, form="\\u{:04x}", which=lambda sign: True):
    return '"' + "".join(form.format(ord(sign)) if which(sign) else sign for sign in text) + '"'


@shape("json", "text")
def every_letter_as_a_number(r):
    r.write = escapes


@shape("json", "text")
def every_letter_as_a_number_in_capitals(r):
    r.write = lambda text: escapes(text, "\\u{:04X}")


@shape("json", "text")
def signs_as_numbers(r):
    r.write = lambda text: escapes(text, which=lambda sign: not sign.isalnum())


@shape("json", "text")
def letters_as_numbers(r):
    r.write = lambda text: escapes(text, which=str.isalpha)


@shape("json", "text")
def slashes_with_a_backslash(r):
    r.write = lambda text: json.dumps(text, ensure_ascii=False).replace("/", "\\/")


@shape("json", "text")
def zero_byte_as_a_number_before_the_text(r):
    r.write = lambda text: '"\\u0000' + json.dumps(text, ensure_ascii=False)[1:]


@shape("json", "text")
def line_break_inside_the_quotes(r):
    r.write = lambda text: '"lamp\n' + json.dumps(text, ensure_ascii=False)[1:]


@shape("json", "text")
def half_a_pair_before_the_text(r):
    r.write = lambda text: '"\\ud800' + json.dumps(text, ensure_ascii=False)[1:]


@shape("json", "text")
def text_in_single_quotes(r):
    r.write = lambda text: "'" + text.replace("'", "\\'") + "'"


@shape("json", "text")
def json_inside_the_text(r):
    r.write = lambda text: json.dumps(json.dumps({"comment": text}, ensure_ascii=False), ensure_ascii=False)


# json: where the text stands.


@shape("json", "place")
def text_as_a_name(r):
    r.place = lambda written: f"{written}: 1"


@shape("json", "place")
def text_is_the_whole_document(r):
    r.open = r.close = ""
    r.place = lambda written: written


@shape("json", "place")
def text_in_a_list(r):
    r.open, r.close = '["lamp", ', "]"
    r.place = lambda written: written


@shape("json", "place")
def two_equal_names_and_the_text_is_last(r):
    r.place = lambda written: f'"comment": "good", "comment": {written}'


@shape("json", "place")
def two_equal_names_and_the_text_is_first(r):
    r.place = lambda written: f'"comment": {written}, "comment": "good"'


@shape("json", "place")
def second_name_written_with_numbers(r):
    r.place = lambda written: f'"comment": "good", "\\u0063omment": {written}'


@shape("json", "place")
def empty_name(r):
    r.place = lambda written: f'"": {written}'


@shape("json", "place")
def name_without_quotes_in_json(r):
    r.place = lambda written: f"comment: {written}"


@shape("json", "place")
def name_with_a_zero_byte(r):
    r.place = lambda written: f'"com\x00ment": {written}'


@shape("json", "place")
def forty_levels_deep(r):
    r.place = lambda written: '"comment": ' + '{"a": [' * 20 + written + "]}" * 20


@shape("json", "place", is_alone=True)
def nine_hundred_levels_deep(r):
    r.place = lambda written: '"comment": ' + "[" * 900 + written + "]" * 900


@shape("json", "place", is_alone=True)
def behind_a_text_of_ten_thousand_letters(r):
    r.before = f'"note": "{"lamp " * 2000}", '


@shape("json", "place", is_alone=True)
def behind_a_text_of_ninety_thousand_letters(r):
    r.before = f'"note": "{"lamp " * 18000}", '


@shape("json", "place", is_alone=True)
def behind_a_thousand_other_fields(r):
    r.before = "".join(f'"f{number}": {number}, ' for number in range(1000))


# json: what stands around it.


@shape("json", "around")
def comment_between_stars(r):
    r.before += "/* a note */ "


@shape("json", "around")
def comment_behind_two_slashes(r):
    r.before += "// a note\n"


@shape("json", "around")
def comma_before_the_end(r):
    r.after += ","


@shape("json", "around")
def not_a_number(r):
    r.after += ', "size": NaN'


@shape("json", "around")
def endless_number(r):
    r.after += ', "size": -Infinity'


@shape("json", "around")
def number_with_a_zero_in_front(r):
    r.after += ', "size": 007'


@shape("json", "around")
def number_too_large_for_every_type(r):
    r.after += ', "size": 1e99999'


@shape("json", "around")
def many_empty_lines_before_the_document(r):
    r.front += "\r\n\t " * 50


@shape("json", "around")
def words_behind_the_document(r):
    r.behind += " and more"


@shape("json", "around")
def second_document_behind_the_first(r):
    r.behind += '\n{"name": "second"}'


@shape("json", "around")
def bracket_too_many_at_the_end(r):
    r.behind += "}"


@shape("json", "around")
def zero_byte_behind_the_document(r):
    r.behind += "\x00"


@shape("json", "around")
def last_bracket_is_missing(r):
    r.close = ""


@shape("json", "around")
def line_against_scripts_before_the_document(r):
    r.front += ")]}',\n"


# json and xml: the coding of the letters.


@shape("json xml", "coding")
def mark_of_utf_8_at_the_start(r):
    r.encode = lambda text: raw(text.encode("utf-8-sig"))


def declare(r, name):
    if r.format == "xml":
        r.declaration = r.declaration.replace("UTF-8", name)


@shape("json xml", "coding")
def utf_16_with_a_mark(r):
    declare(r, "UTF-16")
    r.encode = lambda text: raw(b"\xff\xfe" + text.encode("utf-16-le"))


@shape("json xml", "coding")
def utf_16_with_the_large_byte_first(r):
    declare(r, "UTF-16")
    r.encode = lambda text: raw(b"\xfe\xff" + text.encode("utf-16-be"))


@shape("json xml", "coding")
def utf_16_without_a_mark(r):
    declare(r, "UTF-16LE")
    r.encode = lambda text: raw(text.encode("utf-16-le"))


@shape("json xml", "coding")
def utf_32(r):
    declare(r, "UTF-32")
    r.encode = lambda text: raw(text.encode("utf-32"))


@shape("json", "coding")
def byte_that_is_no_letter(r):
    r.before += '"note": "\udcff", '
    r.encode = lambda text: raw(text.encode("utf-8", "surrogateescape"))


@shape("xml", "coding")
def declared_as_latin_1(r):
    declare(r, "ISO-8859-1")
    r.encode = lambda text: raw(text.encode("latin-1"))


@shape("xml", "coding")
def declared_as_windows_1252(r):
    declare(r, "windows-1252")
    r.encode = lambda text: raw(text.encode("cp1252"))


@shape("xml", "coding")
def coding_of_a_mainframe(r):
    declare(r, "IBM037")
    r.encode = lambda text: raw(text.encode("cp037"))


@shape("xml", "coding")
def utf_7(r):
    declare(r, "UTF-7")
    r.encode = lambda text: raw(text.encode("utf-7"))


@shape("xml", "coding")
def declared_as_utf_16_but_is_utf_8(r):
    declare(r, "UTF-16")


@shape("xml", "coding")
def declared_with_an_unknown_name(r):
    declare(r, "x-lamp")


# xml: how the text is written.


@shape("xml", "text")
def letters_as_decimal_numbers(r):
    r.write = lambda text: "".join(f"&#{ord(sign)};" for sign in text)


@shape("xml", "text")
def letters_as_hexadecimal_numbers(r):
    r.write = lambda text: "".join(f"&#x{ord(sign):x};" for sign in text)


@shape("xml", "text")
def numbers_with_many_zeros(r):
    r.write = lambda text: "".join(f"&#x{ord(sign):012x};" for sign in text)


@shape("xml", "text")
def only_the_signs_as_numbers(r):
    r.write = lambda text: "".join(sign if sign.isalnum() else f"&#{ord(sign)};" for sign in text)


@shape("xml", "text")
def in_a_cdata_section(r):
    r.write = lambda text: f"<![CDATA[{text}]]>"


@shape("xml", "text")
def in_cdata_sections_of_three_letters(r):
    r.write = lambda text: "".join(f"<![CDATA[{text[at : at + 3]}]]>" for at in range(0, len(text), 3))


@shape("xml", "text")
def half_in_a_cdata_section(r):
    r.write = lambda text: f"{escape(text[: len(text) // 2])}<![CDATA[{text[len(text) // 2 :]}]]>"


def split(text, between):
    return between.join(escape(text[at : at + 4]) for at in range(0, len(text), 4))


@shape("xml", "text")
def comments_within_the_text(r):
    r.write = lambda text: split(text, "<!-- a -->")


@shape("xml", "text")
def instructions_within_the_text(r):
    r.write = lambda text: split(text, "<?a b?>")


def entity(name, text):
    """The value of an entity is read twice, so its signs are written as numbers of numbers."""
    return f'<!ENTITY {name} "{"".join(sign if sign.isalnum() else f"&#38;#{ord(sign)};" for sign in text)}">'


@shape("xml", "text")
def in_an_entity(r):
    r.declared.append(entity("lamp", r.value))
    r.write = lambda text: "&lamp;"


@shape("xml", "text")
def in_two_entities(r):
    half = len(r.value) // 2
    r.declared += [entity("a", r.value[:half]), entity("b", r.value[half:])]
    r.write = lambda text: "&a;&b;"


@shape("xml", "text")
def in_an_entity_within_an_entity(r):
    r.declared += [entity("inner", r.value), '<!ENTITY outer "&inner;">']
    r.write = lambda text: "&outer;"


@shape("xml", "text")
def in_an_entity_with_cdata(r):
    r.declared.append(f'<!ENTITY lamp "<![CDATA[{r.value}]]>">')
    r.write = lambda text: "&lamp;"


# xml: where the text stands.


@shape("xml", "place")
def text_in_an_attribute(r):
    r.place = lambda written: f'<comment text="{written}"/>'


@shape("xml", "place")
def attribute_in_single_quotes(r):
    r.place = lambda written: "<comment text='" + written.replace("'", "&apos;") + "'/>"


@shape("xml", "place")
def attribute_with_a_namespace(r):
    r.place = lambda written: f'<comment xmlns:s="urn:shop" s:text = "{written}"/>'


@shape("xml", "place")
def attribute_given_by_the_doctype(r):
    text = "".join(sign if sign.isalnum() else f"&#{ord(sign)};" for sign in r.value)
    r.declared.append(f'<!ATTLIST comment text CDATA "{text}">')
    r.place = lambda written: "<comment/>"


@shape("xml", "place")
def name_with_a_namespace(r):
    r.place = lambda written: f'<s:comment xmlns:s="urn:shop">{written}</s:comment>'


@shape("xml", "place")
def namespace_without_a_prefix(r):
    r.place = lambda written: f'<comment xmlns="urn:shop">{written}</comment>'


@shape("xml", "place")
def prefix_that_nobody_declared(r):
    r.place = lambda written: f"<s:comment>{written}</s:comment>"


@shape("xml", "place")
def name_with_letters_of_another_language(r):
    r.place = lambda written: f"<коммент>{written}</коммент>"


@shape("xml", "place")
def tags_spread_over_lines(r):
    r.place = lambda written: f"<comment\n\t>{written}</comment\n>"


@shape("xml", "place")
def text_beside_other_elements(r):
    r.place = lambda written: f"<comment><b>good</b>{written}<b/></comment>"


@shape("xml", "place")
def in_an_envelope(r):
    space = "http://schemas.xmlsoap.org/soap/envelope/"
    r.place = lambda written: f'<e:Envelope xmlns:e="{space}"><e:Body><comment>{written}</comment></e:Body></e:Envelope>'


@shape("xml", "place")
def two_hundred_levels_deep(r):
    r.place = lambda written: "<a>" * 200 + written + "</a>" * 200


@shape("xml", "place", is_alone=True)
def behind_an_element_of_ten_thousand_letters(r):
    r.before = f"<note>{'lamp ' * 2000}</note>"


@shape("xml", "place", is_alone=True)
def behind_an_element_of_ninety_thousand_letters(r):
    r.before = f"<note>{'lamp ' * 18000}</note>"


@shape("xml", "place", is_alone=True)
def behind_a_thousand_other_elements(r):
    r.before = "<a/>" * 1000


# xml: what stands around it.


@shape("xml", "around")
def no_declaration(r):
    r.declaration = ""


@shape("xml", "around")
def declaration_of_version_1_1(r):
    r.declaration = r.declaration.replace("1.0", "1.1")


@shape("xml", "around")
def declaration_in_single_quotes(r):
    r.declaration = r.declaration.replace('"', "'")


@shape("xml", "around")
def empty_line_before_the_declaration(r):
    r.front = "\r\n"


@shape("xml", "around")
def comment_before_the_first_element(r):
    r.declaration += "<!-- <order> -->\n"


@shape("xml", "around")
def instruction_before_the_first_element(r):
    r.declaration += '<?xml-stylesheet href="lamp.css"?>\n'


@shape("xml", "around")
def simple_doctype(r):
    r.doctype = "<!DOCTYPE order>\n"


@shape("xml", "around")
def doctype_that_names_a_file(r):
    r.doctype = '<!DOCTYPE order SYSTEM "order.dtd">\n'


@shape("xml", "around")
def words_behind_the_last_element(r):
    r.behind = " and more"


@shape("xml", "around")
def second_document_behind_the_last_element(r):
    r.behind = "<order/>"


@shape("xml", "around")
def last_element_is_not_closed(r):
    r.close = ""


@shape("xml", "around")
def zero_byte_behind_the_last_element(r):
    r.behind = "\x00"


def chosen(format):
    """The names of the shapes that are used together: none, each one alone, and pairs."""
    names = list(SHAPES[format])
    fit = [
        (one, two)
        for number, one in enumerate(names)
        for two in names[number + 1 :]
        if SHAPES[format][one][0] != SHAPES[format][two][0] and not SHAPES[format][one][1] and not SHAPES[format][two][1]
    ]
    pairs = random.Random(f"shapes of {format}").sample(fit, PAIRS)
    return [(), *((name,) for name in names), *pairs]


def requests():
    """Every request as a record, still without the readers."""
    payloads = [(name, *about) for name, about in ATTACKS.items()] + [(name, "ordinary", value) for name, value in ORDINARY.items()]
    for format in FORMATS:
        for names in chosen(format):
            for payload, kind, value in payloads:
                request = Request(format, value)
                try:
                    for name in names:
                        SHAPES[format][name][2](request)
                    whole = str(request)
                except UnicodeEncodeError:
                    continue  # this coding has no such letter
                shape = list(names) or ["nothing unusual"]
                yield {"format": format, "shape": shape, "payload": payload, "kind": kind, "value": value, "request": whole}
