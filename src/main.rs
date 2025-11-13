use std::{env, net::UdpSocket};

use crate::modules::dns_message::DNSMessage;
mod modules;

fn main() {
    let args: Vec<String> = env::args().collect();
    let udp_socket = UdpSocket::bind("127.0.0.1:2053").expect("Failed to bind to address");
    let mut buf = [0; 512];
    
    loop {
        match udp_socket.recv_from(&mut buf) {
            Ok((size, source)) => {
                println!("Received {} bytes from {}", size, source);
                let message;
                if args.len() == 3 && args[1] == "--resolver" {
                    let resolver = &args[2];
                    message = DNSMessage::from_bytes(&buf, Some(resolver))
                } else {
                    message = DNSMessage::from_bytes(&buf, None);
                }
                let response = message.to_bytes();
                udp_socket
                    .send_to(&response, source)
                    .expect("Failed to send response");
            }
            Err(e) => {
                eprintln!("Error receiving data: {}", e);
                break;
            }
        }
    }
}
