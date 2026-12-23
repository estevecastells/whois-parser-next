require 'spec_helper'
require 'whois/parser'

# The shapes of the replies obtained over port 43 on 2026-12-23, with every
# value replaced by a synthetic one.
describe Whois::Parsers, "port 43 replies" do
  def parse(host, body)
    Whois::Parser.parser_klass(host).new(Whois::Record::Part.new(body: body, host: host))
  end

  def verdict(parser)
    [parser.status, parser.registered?, parser.available?]
  end

  day = ->(time) { time&.strftime("%Y-%m-%d") }

  icann_record = <<~WHOIS
    Domain Name: example.test
    Registry Domain ID: D1-TEST
    Registrar URL: https://registrar.example
    Updated Date: 2026-01-02T03:04:05Z
    Creation Date: 2020-01-02T03:04:05Z
    Registry Expiry Date: 2030-01-02T03:04:05Z
    Registrar: Example Registrar
    Registrar IANA ID: 9999
    Domain Status: ok https://icann.org/epp#ok
    Name Server: ns1.example.test
    Name Server: ns2.example.test
  WHOIS

  {
    "whois.nic.accountant" => "No Data Found",
    "whois.nic.as" => 'No match for "absent.as".',
    "whois.nic.beer" => "No Data Found",
    "whois.nic.berlin" => "The queried object does not exist",
    "whois.nic.bible" => "No Data Found",
    "whois.nic.bond" => "The queried object does not exist: DOMAIN NOT FOUND",
    "whois.nic.charity" => "Domain not found.",
    "whois.nic.gf" => "%%\n%% NOT FOUND",
    "whois.nic.hamburg" => "The queried object does not exist",
    "whois.nic.london" => "The queried object does not exist: DOMAIN NOT FOUND",
    "whois.nic.makeup" => "The queried object does not exist: DOMAIN NOT FOUND",
    "whois.nic.moscow" => "Domain not found.",
    "whois.nic.mq" => "%%\n%% NOT FOUND",
    "whois.nic.net.bw" => "Domain Name: absent.co.bw\nThe queried object does not exist: No Object Found",
    "whois.nic.ooo" => "The queried object does not exist: DOMAIN NOT FOUND",
    "whois.nic.skin" => "The queried object does not exist: DOMAIN NOT FOUND",
    "whois.nic.sport" => "The queried object does not exist: no matching objects found",
    "whois.nic.tf" => "%%\n%% NOT FOUND",
    "whois.nic.tel" => "The queried object does not exist: no matching objects found",
    "whois.nic.xin" => "Domain not found.",
    "whois.ngtld.cn" => "The queried object does not exist: absent.xn--55qx5d (No matching record.)"
  }.each do |host, text|
    it "reads the absence of #{host}" do
      footer = "\n>>> Last update of WHOIS database: 2026-12-23T09:00:00Z <<<\n\n" \
               "Terms of Use: the Domain Name: and Registrar: fields are for information only.\n"
      parser = parse(host, text + footer)

      expect(verdict(parser)).to eq([:available, false, true])
    end

    it "doesn't read the absence of #{host} together with a record or a reservation" do
      expect(parse(host, "#{icann_record}#{text}\n").available?).to eq(false)
      expect(parse(host, "#{text}\n>>> This name is not available for registration.\n").available?).to eq(false)
    end
  end

  it "reads the record of .ai" do
    parser = parse("whois.nic.ai", icann_record.sub("example.test", "example.ai"))

    expect(verdict(parser)).to eq([:registered, true, false])
    expect(parser.domain).to eq("example.ai")
    expect([parser.created_on, parser.updated_on, parser.expires_on].map(&day)).to eq(%w[2020-01-02 2026-01-02 2030-01-02])
    expect(parser.registrar.name).to eq("Example Registrar")
    expect(parser.nameservers.map(&:name)).to eq(%w[ns1.example.test ns2.example.test])
  end

  it "doesn't read the missing domain of .bj as registered" do
    parser = parse("whois.nic.bj", <<~WHOIS)
      Domain Name: absent.bj
      Domain Status: No Object Found
      >>> Last update of WHOIS database: 2026-12-23T09:00:00.000Z <<<

      TERMS OF USE: You are not authorized to access or query our WHOIS database.
    WHOIS
    expect(verdict(parser)).to eq([:available, false, true])
  end

  it "has no domain in the absence of .je" do
    parser = parse("whois.je", "NOT FOUND\n")
    expect(verdict(parser)).to eq([:available, false, true])
    expect(parser.domain).to be_nil
  end

  it "reads the replies of .tc with an escaped footer" do
    footer = "\n&gt;&gt;&gt; Last update of WHOIS database: 2026-12-23T09:00:00.000Z &lt;&lt;&lt;\n\n" \
             "The data in the WHOIS database of TC Registry is provided for information purposes, and\n" \
             "its accuracy is not guaranteed.\nBy submitting this query, you agree to abide by this policy.\n"
    record = parse("whois.nic.tc", <<~WHOIS + footer)
      Domain Name: example.tc
      WHOIS Server: whois.nic.tc
      Creation Date: 2014-12-24T05:00:00.0Z
      Registry Expiry Date: 2027-12-24T05:00:00.0Z
      Sponsoring Registrar: Example Registrar
      Domain Status: ok
      Name Server: ns1.example.test
      Name Server: ns2.example.test
      DNSSEC: unsigned
      Additional Section
      Sponsoring Registrar URL: https://registrar.example
    WHOIS
    expect(verdict(record)).to eq([:registered, true, false])
    expect([record.created_on, record.expires_on].map(&day)).to eq(%w[2014-12-24 2027-12-24])
    expect(record.nameservers.map(&:name)).to eq(%w[ns1.example.test ns2.example.test])

    absent = parse("whois.nic.tc", "Domain Name: absent.tc\nDomain Status: No Object Found\n#{footer}")
    expect(verdict(absent)).to eq([:available, false, true])
  end

  it "reads the absence of .tn, and has no verdict for its header alone" do
    header = "NIC Whois server for cTLDs : .tn\nAll rights reserved\nCopyright \"Example - https://whois.example\n\n"
    absent = parse("whois.ati.tn", "#{header}NO OBJECT FOUND!\nobject:.............absent.tn\ntype:...............domain\n")
    expect(verdict(absent)).to eq([:available, false, true])
    expect(absent.disclaimer).to include("All rights reserved")

    expect(verdict(parse("whois.ati.tn", header))).to eq([:unknown, false, false])
  end

  it "reads a restricted name of the Korean registry as reserved" do
    parser = parse("whois.kr", <<~WHOIS)
      query : example.xn--3e0b707e

      # ENGLISH

      This request domain name is restricted to specifically qualified registrants for stable management of domain names.

      - KISA/KRNIC WHOIS Service -
    WHOIS
    expect(verdict(parser)).to eq([:reserved, false, false])
  end

  it "reads a restricted name of .ir as reserved" do
    parser = parse("whois.nic.ir", <<~WHOIS)
      % This is the IRNIC Whois server v2.0.0.

      % Information related to 'example.ir'

      domain:\t\texample.ir
      ascii:\t\texample.ir
      remarks:\tThis domain is only available for registration under certain conditions
      source:\t\tIRNIC
    WHOIS
    expect(verdict(parser)).to eq([:reserved, false, false])
  end

  it "reads the registrar, the nameservers and the last update of .mc" do
    parser = parse("whois.nic.mc", <<~WHOIS)
      >> Welcome to the NIC Monaco Whois server.
      Domain             : EXAMPLE.MC
      Status             : ACTIVE
      Registrar          : Example Registrar

      nserver            : ns1.example.test
      nserver            : ns2.example.test

      Created            : 2007-01-08T11:06:00Z
      Expires on         : 2027-01-08
      Last update        : 2026-01-08T00:10:01Z

      Registrar          : Example Registrar
      Registrar          : 1 Example Street
      >>>> Last update of WHOIS Database : 2026-12-23T09:00:00Z <<<<
    WHOIS
    expect(verdict(parser)).to eq([:registered, true, false])
    expect(parser.registrar.name).to eq("Example Registrar")
    expect(parser.nameservers.map(&:name)).to eq(%w[ns1.example.test ns2.example.test])
    expect(day[parser.updated_on]).to eq("2026-01-08")
  end

  it "reads the absence of the internationalized TLD of Mauritania" do
    parser = parse("whois.nic.mr", "Domain Name: absent.xn--mgbah1a3hjkrd\nThe queried object does not exist: No Object Found\n")
    expect(verdict(parser)).to eq([:available, false, true])
  end

  it "reads the dates and the registrar of .il" do
    parser = parse("whois.isoc.org.il", <<~WHOIS)
      query:        example.co.il

      domain:       example.co.il

      nserver:      ns1.example.test
      assigned:     05-06-1999
      validity:     07-08-2027
      status:       Transfer Locked
      changed:      domain-registrar AT isoc.org.il 20181216 (Changed)

      registrar name: Example Registrar
      registrar info: https://registrar.example
    WHOIS
    expect(verdict(parser)).to eq([:registered, true, false])
    expect([parser.created_on, parser.expires_on].map(&day)).to eq(%w[1999-06-05 2027-08-07])
    expect(parser.registrar.name).to eq("Example Registrar")
  end

  it "reads the registrar of .th" do
    parser = parse("whois.thnic.co.th", <<~WHOIS)
      Domain Name:                EXAMPLE.CO.TH
      Registrar:                  Example Registrar
      Name Server:                NS1.EXAMPLE.TEST
      Status:                     ACTIVE
      Created date:               08 Oct 2004
    WHOIS
    expect(verdict(parser)).to eq([:registered, true, false])
    expect(parser.registrar.name).to eq("Example Registrar")
  end

  it "reads the absence of the internationalized TLD of Saudi Arabia" do
    parser = parse("whois.nic.net.sa", "No Match for domain: absent.xn--mgberp4a5d4ar\n")
    expect(verdict(parser)).to eq([:available, false, true])
  end

  it "reads the absence of .sg with its notice" do
    parser = parse("whois.sgnic.sg", "Not found: absent.sg\n\n% ----\n% SGNIC WHOIS Server\n% ----\n%\n% For information only.\n")
    expect([parser.registered?, parser.available?]).to eq([false, true])
  end

  it "reads the record of .ye, which has no status or creation date" do
    record = <<~WHOIS
      Domain Name: EXAMPLE.YE
      Registrar: Example Registrar
      Updated Date: 2023-08-01T22:04:40.000Z
      Name Server: ns1.example.test
      Name Server: ns2.example.test

      >>> Last update of WHOIS database: 2026-12-23T09:00:00.000Z <<<
    WHOIS
    parser = parse("whois.y.net.ye", record)
    expect(verdict(parser)).to eq([:registered, true, false])
    expect(parser.registrar.name).to eq("Example Registrar")

    expect(verdict(parse("whois.y.net.ye", "NOT FOUND\n"))).to eq([:available, false, true])
    expect(verdict(parse("whois.y.net.ye", record.gsub(/^Name Server.*\n/, "")))).to eq([:unknown, false, false])
    expect(verdict(parse("whois.y.net.ye", "#{record}NOT FOUND\n"))).to eq([:unknown, false, false])
  end
end
