use xdpilone::{Errno, IfInfo};

pub fn ifinfo(ifname: String, queue_id: Option<u32>) -> Result<IfInfo, Errno> {
    let mut bytes = String::from(&ifname);
    bytes.push('\0');
    let bytes = bytes.as_bytes();
    let name = core::ffi::CStr::from_bytes_with_nul(bytes).unwrap();

    let mut info = IfInfo::invalid();
    info.from_name(name)?;
    if let Some(queue) = queue_id {
        info.set_queue(queue);
    }

    Ok(info)
}
