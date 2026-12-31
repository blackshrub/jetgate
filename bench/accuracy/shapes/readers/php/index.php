<?php
// Answers with all texts that PHP has found in the body: $_POST and $_FILES, json_decode, SimpleXML.
function texts($value): array {
    if (is_string($value)) return [$value];
    $found = [];
    foreach (is_array($value) ? $value : [] as $key => $inner) array_push($found, (string) $key, ...texts($inner));
    return $found;
}

function elements(SimpleXMLElement $element, array $spaces): array {
    $found = [$element->getName(), (string) $element];
    foreach ($spaces as $space) {
        foreach ($element->attributes($space) as $name => $value) array_push($found, $name, (string) $value);
        foreach ($element->children($space) as $inner) array_push($found, ...elements($inner, $spaces));
    }
    return $found;
}

$body = file_get_contents('php://input');
switch ($_SERVER['REQUEST_URI']) {
    case '/multipart':
        $found = texts($_POST);
        foreach ($_FILES as $name => $file) array_push($found, $name, ...texts($file['name']));
        break;
    case '/json':
        $found = texts(json_decode($body, true));
        break;
    default:
        $document = simplexml_load_string($body);
        $found = $document ? elements($document, [null, ...array_values($document->getNamespaces(true))]) : [];
}
header('Content-Type: application/json');
echo json_encode($found, JSON_INVALID_UTF8_SUBSTITUTE);
