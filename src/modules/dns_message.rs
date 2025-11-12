pub struct DNSMessage {
    header: DNSHeader,
    questions: Vec<DNSQuestion>,
}

impl DNSMessage {
    pub fn _from_bytes(data: &[u8]) -> Self {
        let header = DNSHeader::_from_bytes(&data[..12]);
        let question = DNSQuestion::new("", 1, 1);
        let questions = vec![question];
        Self { header, questions }
    }
    pub fn new() -> Self {
        let mut header = DNSHeader::new();
        let question = DNSQuestion::new("codecrafters.io", 1, 1);
        let questions = vec![question];
        header.qdcount = questions.len() as u16;
        Self { header, questions }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut message_bytes = self.header.to_bytes();
        for question in &self.questions {
            message_bytes.extend(question.to_bytes());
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
    fn _from_bytes(_data: &[u8]) -> Self {
        Self::new()
    }
    fn new() -> Self {
        Self { 
            packet_id: 1234,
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

struct DNSQuestion {
    domain: String,
    qtype: u16,
    qclass: u16,
}

impl DNSQuestion {
    fn new(domain: &str, qtype: u16, qclass: u16) -> Self {
        Self { domain: domain.into(), qtype, qclass }
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut question_bytes = vec![];
        for section in self.domain.split('.') {
            question_bytes.push(section.bytes().len() as u8);
            question_bytes.extend(section.as_bytes());
        }
        question_bytes.push(0);
        question_bytes.extend(self.qtype.to_be_bytes());
        question_bytes.extend(self.qclass.to_be_bytes());
        question_bytes
    }
}