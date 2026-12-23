require 'spec_helper'
require 'whois/parsers/base_icann_registry'

describe Whois::Parsers::BaseIcannRegistry do
  let(:reliable) { Class.new(described_class) { self.absence_reliable = true } }

  let(:record) do
    <<~WHOIS
      Domain Name: EXAMPLE.TEST
      Registry Domain ID: D1-TEST
      Registrar URL: https://registrar.example
      Updated Date: 2026-01-02T03:04:05Z
      Creation Date: 2020-01-02T03:04:05Z
      Registry Expiry Date: 2030-01-02T03:04:05Z
      Registrar: Example Registrar
      Registrar IANA ID: 9999
      Domain Status: ok https://icann.org/epp#ok
      Registrant Organization: Example Org
      Registrant Country: ES
      Name Server: NS1.EXAMPLE.TEST
      Name Server: ns2.example.test 192.0.2.1 2001:db8::1
      DNSSEC: unsigned
      >>> Last update of WHOIS database: 2026-12-23T09:00:00Z <<<
    WHOIS
  end

  def parse(body, klass = reliable)
    klass.new(Whois::Record::Part.new(body: body, host: "whois.example.test"))
  end

  it "reads a record" do
    parser = parse(record)

    expect(parser.status).to eq(:registered)
    expect(parser.registered?).to eq(true)
    expect(parser.available?).to eq(false)
    expect(parser.domain).to eq("example.test")
    expect(parser.domain_id).to eq("D1-TEST")
    expect(parser.created_on).to eq(Time.utc(2020, 1, 2, 3, 4, 5))
    expect(parser.updated_on).to eq(Time.utc(2026, 1, 2, 3, 4, 5))
    expect(parser.expires_on).to eq(Time.utc(2030, 1, 2, 3, 4, 5))
    expect(parser.registrar.name).to eq("Example Registrar")
    expect(parser.registrar.id).to eq("9999")
    expect(parser.registrar.url).to eq("https://registrar.example")
    expect(parser.registrant_contacts.map(&:organization)).to eq(["Example Org"])
    expect(parser.nameservers.map(&:name)).to eq(%w[ns1.example.test ns2.example.test])
    expect(parser.nameservers.last.ipv4).to eq("192.0.2.1")
    expect(parser.nameservers.last.ipv6).to eq("2001:db8::1")
  end

  [
    "Domain not found.", "Not found: example.test", "No Data Found", "No matching record.",
    'No match for "EXAMPLE.TEST".', "This domain name has not been registered.",
    "The queried object does not exist: DOMAIN NOT FOUND", "The queried object does not exist: No Object Found",
    ">>> Domain example.test is available for registration", "%% NOT FOUND", "The domain has not been registered.",
    "The queried object does not exist", "The queried object does not exist: example.test",
    "The queried object does not exist: example.test (No matching record.)",
    "The queried object does not exist: (Search Type) domain (Search Keyword) example.test",
    "Domain Name: example.test\nDomain Status: free", "Available\n\n\nNo information was found matching that query."
  ].each do |text|
    it "reads #{text.inspect} as available only on a reliable host" do
      expect(parse("#{text}\n").status).to eq(:available)
      expect(parse("#{text}\n").available?).to eq(true)
      expect(parse("#{text}\n", described_class).status).to eq(:unknown)
      expect(parse("#{text}\n", described_class).available?).to eq(false)
    end
  end

  ["This name is reserved by the registry", "This name is not available for registration.", "Reserved Domain Name"].each do |text|
    it "reads #{text.inspect} as reserved" do
      parser = parse("#{text}\n")
      expect(parser.status).to eq(:reserved)
      expect(parser.registered?).to eq(false)
      expect(parser.available?).to eq(false)
    end
  end

  it "doesn't decide when the TLD is unsupported" do
    expect { parse("TLD is not supported.\n").status }.to raise_error(Whois::ResponseIsUnavailable)
    expect(parse("Domain Name: a.test\n>>> This name is not available for registration:\n>>> Tld not supported by this registry interface\n").status).to eq(:unknown)
  end

  it "doesn't decide when the text is contradictory" do
    expect(parse("Domain not found.\nThis name is reserved\n").status).to eq(:unknown)
    expect(parse("#{record}Not found.\nThis name is reserved\n").status).to eq(:unknown)
  end

  it "doesn't take a record with an unknown status as a registration" do
    expect(parse(record.sub("ok https://icann.org/epp#ok", "banana")).status).to eq(:unknown)
  end

  it "doesn't take a record with only the domain name as a registration" do
    expect(parse("Domain Name: example.test\n").status).to eq(:unknown)
  end

  it "has no contact when the record is redacted" do
    expect(parse(record.gsub(/^Registrant .*\n/, "")).registrant_contacts).to eq([])
  end
end
