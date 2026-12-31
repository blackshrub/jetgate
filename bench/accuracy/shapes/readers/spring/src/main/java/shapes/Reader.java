package shapes;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/** Answers with all texts that Spring and Jackson have found in the body. */
@SpringBootApplication
@RestController
public class Reader {
    public static void main(String[] arguments) {
        SpringApplication.run(Reader.class, arguments);
    }

    private static List<String> texts(JsonNode node, List<String> found) {
        if (node.isTextual()) found.add(node.textValue());
        node.fieldNames().forEachRemaining(found::add);
        node.forEach(inner -> texts(inner, found));
        return found;
    }

    @PostMapping(path = "/multipart", produces = "application/json")
    List<String> multipart(@RequestParam MultiValueMap<String, String> fields, @RequestParam MultiValueMap<String, MultipartFile> files) {
        List<String> found = new ArrayList<>();
        fields.forEach((name, values) -> { found.add(name); found.addAll(values); });
        files.forEach((name, list) -> list.forEach(file -> { found.add(name); found.add(file.getOriginalFilename()); }));
        return found;
    }

    @PostMapping(path = {"/json", "/xml"}, produces = "application/json")
    List<String> document(@RequestBody JsonNode node) {
        return texts(node, new ArrayList<>());
    }
}
