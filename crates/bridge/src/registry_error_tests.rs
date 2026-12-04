use windows::core::HRESULT;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PATH_NOT_FOUND};

use super::*;

#[skuld::test]
fn only_a_not_found_answer_is_missing_and_only_a_deleted_key_is_gone_besides() {
    let answers = |code: u32| {
        let error = Error::from_hresult(HRESULT::from_win32(code));
        (missing(&error), gone(&error))
    };
    assert_eq!(answers(ERROR_FILE_NOT_FOUND.0), (true, true));
    assert_eq!(answers(ERROR_KEY_DELETED.0), (false, true));
    // Anything else leaves it unknown whether the key or value exists.
    for code in [ERROR_ACCESS_DENIED.0, ERROR_PATH_NOT_FOUND.0, 0x57, 1450] {
        assert_eq!(answers(code), (false, false), "{code}");
    }
}
