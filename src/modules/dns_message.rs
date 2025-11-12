pub struct DNSMessage {
    header: DNSHeader,
}

impl DNSMessage {
    pub fn _from_bytes(data: &[u8]) -> Self {
        let header = DNSHeader::_from_bytes(&data[..12]);
        Self { header }
    }
    pub fn new() -> Self {
        let header = DNSHeader::new();
        Self { header }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        self.header.to_bytes()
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