//! What a parser has to say beyond its entries.
//!
//! A source can be damaged in a way that costs part of it and not the
//! rest: one subkey of a registry key that cannot be read, one page of a
//! database. The parser reads what is there, and says here what it could
//! not. Whoever runs the parser takes what was said when it is done and
//! puts it with the artifact's notes, so that a reader of the results is
//! told that they are not the whole of what the source held.
//!
//! The notes are kept for the thread the parser runs on, so parsers
//! running side by side do not get one another's.

use std::cell::RefCell;

/// No more notes than this are kept from one parse: a source damaged all
/// through would otherwise say so once for every part of it.
const MOST: usize = 50;

#[derive(Default)]
struct Notes {
    said: Vec<String>,
    more: usize,
}

thread_local! {
    static NOTES: RefCell<Notes> = RefCell::new(Notes::default());
}

/// Adds a note, once however often it is said.
pub fn add(note: impl Into<String>) {
    let note = note.into();
    NOTES.with(|notes| {
        let mut notes = notes.borrow_mut();
        if notes.said.contains(&note) {
            return;
        }
        if notes.said.len() < MOST {
            notes.said.push(note);
        } else {
            notes.more += 1;
        }
    });
}

/// What has been said on this thread since it was last asked, which is
/// then forgotten.
pub fn take() -> Vec<String> {
    NOTES.with(|notes| {
        let Notes { mut said, more } = std::mem::take(&mut *notes.borrow_mut());
        if more > 0 {
            said.push(format!("and {more} more notes of damage, not listed"));
        }
        said
    })
}

/// Runs `parse` and gives what it returned with what it said.
pub fn taking<T>(parse: impl FnOnce() -> T) -> (T, Vec<String>) {
    take();
    let returned = parse();
    (returned, take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_is_kept_once_and_no_more_than_can_be_read() {
        let ((), said) = taking(|| {
            add("one");
            add("one");
            add("two");
        });
        assert_eq!(said, ["one", "two"]);
        assert!(take().is_empty());

        let ((), said) = taking(|| {
            for number in 0..MOST + 7 {
                add(format!("note {number}"));
            }
        });
        assert_eq!(said.len(), MOST + 1);
        assert_eq!(said[MOST], "and 7 more notes of damage, not listed");
    }
}
