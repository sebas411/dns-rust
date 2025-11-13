use std::net::UdpSocket;

fn parse_domain_name(data: &[u8], offset: u16) -> (String, usize) {
    let mut i = offset as usize;
    let mut domain_name = String::new();
    while i < data.len() && data[i] != 0 {
        if i != offset as usize {
            domain_name.push('.');
        }
        let is_pointer = data[i] & (128+64) == 128+64;
        if is_pointer {
            let offset = u16::from_be_bytes([data[i] &(255-(128+64)), data[i+1]]);
            domain_name.push_str(&parse_domain_name(data, offset).0);
            i += 1;
            break;
        }
        let section_length = data[i] as usize;
        let section_string = String::from_utf8(data[i+1..i+1+section_length].to_vec()).unwrap();
        domain_name.push_str(&section_string);
        i += section_length + 1;
    }
    (domain_name, i + 1 - offset as usize)
}

pub struct DNSMessage {
    header: DNSHeader,
    questions: Vec<DNSQuestion>,
    answers: Vec<DNSAnswer>,
}

impl DNSMessage {
    pub fn from_bytes(data: &[u8], resolver: Option<&str>) -> Self {
        let header = DNSHeader::from_bytes(&data[..12]);
        let mut questions = vec![];
        let mut answers = vec![];
        let mut current_offset = 12;
        for _ in 0..header.qdcount {
            let (domain_name, parsed) = parse_domain_name(data, current_offset);
            let question = DNSQuestion::new(&domain_name, 1, 1);
            // get answer
            match resolver {
                Some(resolver_address) => {
                    // Resolve
                    let udp_socket = UdpSocket::bind("127.0.0.1:20053").expect("Failed to bind to address");
                    udp_socket.connect(resolver_address).expect("Failed to connect to resolver.");
                    let mut buf = [0; 512];
                    let mut out_header = DNSHeader::from_bytes(&data[..12]);
                    out_header.ancount = 0;
                    out_header.qdcount = 1;
                    out_header.qr_ind = false;
                    out_header.packet_id = 2012;
                    let out_questions = vec![question.clone()];
                    let out_answers = vec![];
                    let out_message = Self { header: out_header, questions: out_questions, answers: out_answers };
                    udp_socket.send(&out_message.to_bytes()).expect("Failed to send message to resolver.");
                    match udp_socket.recv(&mut buf) {
                        Ok(size) => {
                            println!("Received {} bytes from resolver.", size);
                            let answer = DNSAnswer::from_bytes(&buf[12..]);
                            answers.push(answer);
                        },
                        Err(e) => {
                            eprintln!("Error receiving data: {}", e);
                        }
                    }
                },
                None => {
                    let answer = DNSAnswer::new(&domain_name, 1, 1, 300, 4, &vec![8,8,8,8]);
                    answers.push(answer);
                }
            }
            questions.push(question);
            current_offset += parsed as u16 + 4;
        }
        Self { header, questions, answers }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut message_bytes = self.header.to_bytes();
        for question in &self.questions {
            message_bytes.extend(question.to_bytes());
        }
        for answer in &self.answers {
            message_bytes.extend(answer.to_bytes());
        }
        message_bytes
    }
}

struct DNSHeader {
    packet_id: u16,
    qr_ind: bool,
    opcode: u8,
    aa: bool,
    tc: bool,
    rd: bool,
    ra: bool,
    rcode: u8,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
}

impl DNSHeader {
    fn from_bytes(data: &[u8]) -> Self {
        let packet_id = u16::from_be_bytes(data[..2].try_into().unwrap());
        let opcode = (data[2] & (64 + 32 + 16 + 8)) >> 3;
        let rd = data[2] & 1 == 1;
        let rcode;
        if opcode == 0 {
            rcode = 0;
        } else {
            rcode = 4
        }
        let qdcount = u16::from_be_bytes(data[4..6].try_into().unwrap());
        let mut me = Self::new(packet_id);
        me.opcode = opcode;
        me.rd = rd;
        me.rcode = rcode;
        me.qdcount = qdcount;
        me.ancount = qdcount;
        me
    }
    fn new(packet_id: u16) -> Self {
        Self { 
            packet_id: packet_id,
            qr_ind: true,
            opcode: 0,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            rcode: 0,
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut header_bytes = vec![];

        let mut bit_pieces = (0u8, 0u8);
        if self.qr_ind {bit_pieces.0 |= 128}
        bit_pieces.0 |= self.opcode << 3;
        if self.aa {bit_pieces.0 |= 4}
        if self.tc {bit_pieces.0 |= 2}
        if self.rd {bit_pieces.0 |= 1}

        if self.ra {bit_pieces.1 |= 128}
        bit_pieces.1 |= self.rcode;

        header_bytes.extend(self.packet_id.to_be_bytes());
        header_bytes.extend([bit_pieces.0, bit_pieces.1]);
        header_bytes.extend(self.qdcount.to_be_bytes());
        header_bytes.extend(self.ancount.to_be_bytes());
        header_bytes.extend(self.nscount.to_be_bytes());
        header_bytes.extend(self.arcount.to_be_bytes());
        
        header_bytes
    }
}

#[derive(Debug, Clone)]
struct DNSQuestion {
    name: String,
    qtype: u16,
    qclass: u16,
}

impl DNSQuestion {
    fn new(name: &str, qtype: u16, qclass: u16) -> Self {
        Self { name: name.into(), qtype, qclass }
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut question_bytes = vec![];
        for section in self.name.split('.') {
            question_bytes.push(section.bytes().len() as u8);
            question_bytes.extend(section.as_bytes());
        }
        question_bytes.push(0);
        question_bytes.extend(self.qtype.to_be_bytes());
        question_bytes.extend(self.qclass.to_be_bytes());
        question_bytes
    }
}

struct DNSAnswer {
    name: String,
    atype: u16,
    aclass: u16,
    ttl: u32,
    length: u16,
    data: Vec<u8>,
}

impl DNSAnswer {
    fn from_bytes(data: &[u8]) -> Self {
        let mut current_offset: usize = 0;
        let (_, parsed) = parse_domain_name(data, current_offset as u16);
        current_offset += parsed + 4;
        let (name, parsed) = parse_domain_name(data, current_offset as u16);
        current_offset += parsed;
        let atype = u16::from_be_bytes(data[current_offset..current_offset+2].try_into().unwrap());
        let aclass = u16::from_be_bytes(data[current_offset+2..current_offset+4].try_into().unwrap());
        let ttl = u32::from_be_bytes(data[current_offset+4..current_offset+8].try_into().unwrap());
        let length = u16::from_be_bytes(data[current_offset+8..current_offset+10].try_into().unwrap());
        let data = data[current_offset+10..current_offset+10+length as usize].to_vec();
        Self::new(&name, atype, aclass, ttl, length, &data)
    }
    fn new(name: &str, atype: u16, aclass: u16, ttl: u32, length: u16, data: &[u8]) -> Self {
        Self { name: name.into(), atype , aclass, ttl, length, data: data.to_vec() }
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut answer_bytes = vec![];
        for section in self.name.split('.') {
            answer_bytes.push(section.bytes().len() as u8);
            answer_bytes.extend(section.as_bytes());
        }
        answer_bytes.push(0);
        answer_bytes.extend(self.atype.to_be_bytes());
        answer_bytes.extend(self.aclass.to_be_bytes());
        answer_bytes.extend(self.ttl.to_be_bytes());
        answer_bytes.extend(self.length.to_be_bytes());
        answer_bytes.extend(&self.data);
        answer_bytes
    }
}
