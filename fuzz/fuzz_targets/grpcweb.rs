//! The body and the types of a browser that speaks gRPC-Web, and the answers that it gets.
#![no_main]
use grpcweb::{Answer, Form, Request, answer_type, form, wanted};
use jetgate_fuzz::pieces;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let (pieces, whole) = pieces(input);
    for form in [Form::Binary, Form::Text] {
        let (at_once, in_pieces) = (read(form, &[whole]), read(form, &pieces));
        assert_eq!(at_once, in_pieces);
        assert!(at_once.0.len() <= whole.len());

        // What we pack can be unpacked, also when every piece was packed on its own.
        let (mut answer, mut sent) = (Answer::new(form), Vec::new());
        pieces.iter().for_each(|piece| answer.write(piece, &mut sent));
        answer.end(pieces.windows(2).map(|pair| (pair[0], pair[1])), &mut sent);
        let (back, end) = read(form, &[&sent]);
        assert_eq!(end, Ok(()));
        let (body, trailers) = back.split_at(whole.len());
        assert_eq!(body, whole);
        let (head, lines) = trailers.split_at(5);
        assert_eq!(head, [&[0x80], &(lines.len() as u32).to_be_bytes()[..]].concat());
        assert!(lines.iter().filter(|&&byte| byte == b'\n').count() < pieces.len(), "a trailer that nobody has sent");
    }
    if let Some((asked, application)) = form(whole) {
        let answered = answer_type(asked, &application).expect("a type of gRPC");
        assert_eq!(form(&answered).map(|(form, _)| form), Some(asked));
    }
    wanted(Form::Binary, pieces);
});

fn read(form: Form, pieces: &[&[u8]]) -> (Vec<u8>, Result<(), grpcweb::Wrong>) {
    let (mut request, mut out) = (Request::new(form), Vec::new());
    let result = pieces.iter().try_for_each(|piece| request.read(piece, &mut out)).and_then(|()| request.end());
    (out, result)
}
