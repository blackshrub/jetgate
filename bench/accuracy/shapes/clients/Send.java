import java.io.File;
import okhttp3.MediaType;
import okhttp3.MultipartBody;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;

/** Sends one body with OkHttp: Send FORMAT TEXT DOCUMENT. */
public class Send {
    public static void main(String[] given) throws Exception {
        RequestBody body = given[0].equals("multipart")
            ? new MultipartBody.Builder().setType(MultipartBody.FORM).addFormDataPart("name", "lamp").addFormDataPart("comment", given[1])
                .addFormDataPart("file", "notes.txt", RequestBody.create(new File("/tmp/notes.txt"), MediaType.parse("text/plain"))).build()
            : RequestBody.create(given[2], MediaType.parse("application/" + given[0] + "; charset=utf-8"));
        new OkHttpClient().newCall(new Request.Builder().url("http://target:8000/" + given[0]).post(body).build()).execute().close();
        System.exit(0);
    }
}
