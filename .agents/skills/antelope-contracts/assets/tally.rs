//@abi action add(owner:name, units:uint64) -> uint64
//@abi table totals i64 { owner:name, total:uint64 }

use antelope_sdk::*;

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if code != receiver {
        return;
    }
    check(action == name("add"), "unknown action");
    let mut bytes = [0u8; 16];
    check(
        action_data_size() == bytes.len(),
        "expected owner and units",
    );
    check(read_action_data(&mut bytes) == bytes.len(), "short action");
    let mut input = Reader::new(&bytes);
    let (Some(owner), Some(units)) = (input.read_name(), input.read_u64()) else {
        check(false, "invalid action");
        return;
    };
    require_auth(owner);
    check(units > 0, "units must be positive");

    let table = TableI64::new(receiver, receiver, name("totals"));
    let itr = table.find(owner);
    let previous = if itr < 0 {
        0
    } else {
        check(table.get(itr, &mut []) == bytes.len(), "invalid row size");
        check(table.get(itr, &mut bytes) == bytes.len(), "short row");
        let mut row = Reader::new(&bytes);
        check(row.read_name() == Some(owner), "wrong owner");
        let Some(value) = row.read_u64() else {
            check(false, "invalid total");
            return;
        };
        value
    };
    let Some(total) = previous.checked_add(units) else {
        check(false, "total overflow");
        return;
    };

    let mut out = Writer::new(&mut bytes);
    check(
        out.write_name(owner) && out.write_u64(total),
        "row encoding failed",
    );
    if itr < 0 {
        table.store(owner, owner, out.as_bytes());
    } else {
        table.update(itr, owner, out.as_bytes());
    }
    set_action_return_value(&total.to_le_bytes());
}
