use crate::errors::Result;
use crate::process::{ProcessInfo, Protocol};
use crate::scanner::PortScanner;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub struct WindowsScanner;

impl WindowsScanner {
    pub fn new() -> Self {
        Self
    }

    fn get_process_name_map() -> HashMap<u32, String> {
        let mut map = HashMap::new();
        unsafe {
            let h_snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if h_snapshot != INVALID_HANDLE_VALUE as HANDLE {
                let mut entry: PROCESSENTRY32W = std::mem::zeroed();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

                if Process32FirstW(h_snapshot, &mut entry) != 0 {
                    loop {
                        let mut len = 0;
                        while len < entry.szExeFile.len() && entry.szExeFile[len] != 0 {
                            len += 1;
                        }
                        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                        map.insert(entry.th32ProcessID, exe_name);

                        if Process32NextW(h_snapshot, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(h_snapshot);
            }
        }
        map
    }

    fn get_process_info(
        pid: u32,
        port: u16,
        protocol: Protocol,
        name_map: &HashMap<u32, String>,
    ) -> ProcessInfo {
        let mut name = name_map.get(&pid).cloned().unwrap_or_else(|| "<unknown>".to_string());
        let mut command = None;

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !handle.is_null() {
                let mut buffer = [0u16; 1024];
                let mut size = buffer.len() as u32;
                let success = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
                CloseHandle(handle);

                if success != 0 {
                    let os_string = OsString::from_wide(&buffer[..size as usize]);
                    if let Ok(path_str) = os_string.into_string() {
                        let path = Path::new(&path_str);
                        if let Some(file_name) = path.file_name() {
                            name = file_name.to_string_lossy().into_owned();
                        }
                        command = Some(path_str);
                    }
                }
            }
        }

        ProcessInfo {
            pid,
            name,
            port,
            protocol,
            command,
            user: None,
        }
    }

    fn get_all_listening_connections(&self) -> Result<Vec<(u16, Protocol, u32)>> {
        let mut connections = Vec::new();

        // 1. TCP IPv4
        let mut size = 0;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let result = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if result == 0 {
                let table_ptr = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                unsafe {
                    let num_entries = (*table_ptr).dwNumEntries as usize;
                    if num_entries > 0 {
                        let table_slice = std::slice::from_raw_parts(
                            &(*table_ptr).table[0] as *const MIB_TCPROW_OWNER_PID,
                            num_entries,
                        );
                        for row in table_slice {
                            if row.dwState == MIB_TCP_STATE_LISTEN as u32 {
                                let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                                if port > 0 {
                                    connections.push((port, Protocol::Tcp, row.dwOwningPid));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. TCP IPv6
        let mut size = 0;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let result = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET6 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if result == 0 {
                let table_ptr = buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                unsafe {
                    let num_entries = (*table_ptr).dwNumEntries as usize;
                    if num_entries > 0 {
                        let table_slice = std::slice::from_raw_parts(
                            &(*table_ptr).table[0] as *const MIB_TCP6ROW_OWNER_PID,
                            num_entries,
                        );
                        for row in table_slice {
                            if row.dwState == MIB_TCP_STATE_LISTEN as u32 {
                                let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                                if port > 0 {
                                    connections.push((port, Protocol::Tcp, row.dwOwningPid));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. UDP IPv4
        let mut size = 0;
        unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
        }
        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let result = unsafe {
                GetExtendedUdpTable(
                    buffer.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if result == 0 {
                let table_ptr = buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
                unsafe {
                    let num_entries = (*table_ptr).dwNumEntries as usize;
                    if num_entries > 0 {
                        let table_slice = std::slice::from_raw_parts(
                            &(*table_ptr).table[0] as *const MIB_UDPROW_OWNER_PID,
                            num_entries,
                        );
                        for row in table_slice {
                            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                            if port > 0 {
                                connections.push((port, Protocol::Udp, row.dwOwningPid));
                            }
                        }
                    }
                }
            }
        }

        // 4. UDP IPv6
        let mut size = 0;
        unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
        }
        if size > 0 {
            let mut buffer = vec![0u8; size as usize];
            let result = unsafe {
                GetExtendedUdpTable(
                    buffer.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET6 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if result == 0 {
                let table_ptr = buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
                unsafe {
                    let num_entries = (*table_ptr).dwNumEntries as usize;
                    if num_entries > 0 {
                        let table_slice = std::slice::from_raw_parts(
                            &(*table_ptr).table[0] as *const MIB_UDP6ROW_OWNER_PID,
                            num_entries,
                        );
                        for row in table_slice {
                            let port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                            if port > 0 {
                                connections.push((port, Protocol::Udp, row.dwOwningPid));
                            }
                        }
                    }
                }
            }
        }

        Ok(connections)
    }
}

impl PortScanner for WindowsScanner {
    fn find_processes_by_port(&self, target_port: u16) -> Result<Vec<ProcessInfo>> {
        let connections = self.get_all_listening_connections()?;
        let name_map = Self::get_process_name_map();
        let mut results = HashMap::new();

        for (port, protocol, pid) in connections {
            if port == target_port {
                let proto_val = match protocol {
                    Protocol::Tcp => 0u8,
                    Protocol::Udp => 1u8,
                };
                results.entry((pid, proto_val)).or_insert_with(|| {
                    Self::get_process_info(pid, port, protocol, &name_map)
                });
            }
        }

        Ok(results.into_values().collect())
    }

    fn find_all_listening(&self) -> Result<Vec<ProcessInfo>> {
        let connections = self.get_all_listening_connections()?;
        let name_map = Self::get_process_name_map();
        let mut results = Vec::new();
        let mut seen = HashSet::new();

        for (port, protocol, pid) in connections {
            let proto_val = match protocol {
                Protocol::Tcp => 0u8,
                Protocol::Udp => 1u8,
            };
            let key = (pid, port, proto_val);
            if seen.insert(key) {
                results.push(Self::get_process_info(pid, port, protocol, &name_map));
            }
        }

        results.sort_by_key(|p| (p.port, p.pid));
        Ok(results)
    }
}
