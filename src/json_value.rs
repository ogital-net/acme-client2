use std::slice::Iter;

use simd_json::{BorrowedValue, Node, ObjectHasher, borrowed::Object};

pub(crate) fn parse_json_value(bytes: &mut [u8]) -> simd_json::Result<BorrowedValue<'_>> {
    let tape = simd_json::to_tape(bytes)?;
    Ok(read_value(&mut tape.0.iter()))
}

fn read_value<'input>(nodes: &mut Iter<'_, Node<'input>>) -> BorrowedValue<'input> {
    match nodes.next().copied().expect("value on validated JSON tape") {
        Node::Static(value) => BorrowedValue::Static(value),
        Node::String(text) => BorrowedValue::String(text.into()),
        Node::Array { len, .. } => {
            let values = (0..len).map(|_| read_value(nodes)).collect();
            BorrowedValue::Array(Box::new(values))
        }
        Node::Object { len, .. } => {
            let mut object = Object::with_capacity_and_hasher(len, ObjectHasher::default());
            for _ in 0..len {
                let Some(&Node::String(key)) = nodes.next() else {
                    unreachable!("object key on validated JSON tape must be a string");
                };
                object.insert(key.into(), read_value(nodes));
            }
            BorrowedValue::from(object)
        }
    }
}

#[cfg(test)]
mod tests {
    use simd_json::prelude::*;

    use super::*;

    #[test]
    fn nested_objects_keep_only_the_last_duplicate_key() {
        let mut bytes = *br#"[{"name":"first","\u006eame":"last"}]"#;
        let value = parse_json_value(&mut bytes).unwrap();
        let object = value[0].as_object().unwrap();

        assert_eq!(object.len(), 1);
        assert_eq!(
            object.get("name").and_then(ValueAsScalar::as_str),
            Some("last")
        );
    }
}
