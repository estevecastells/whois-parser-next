require 'spec_helper'
require 'whois/parser'

# The layouts that these servers answered with on 2026-12-23, with every value
# replaced by a synthetic one.
describe Whois::Parsers, "current ccTLD layouts" do
  def parse(host, body)
    Whois::Parser.parser_klass(host).new(Whois::Record::Part.new(body: body, host: host))
  end

  records = {
    "whois.nic.sn" => [<<~WHOIS, { domain: "example.sn", created_on: "2003-03-22", updated_on: "2026-12-05", expires_on: "2027-12-31", registrar: "Example Registrar" }],
      Whois du Registre .SN

      Nom de domaine:                example.sn
      Date de création:              2003-03-22T00:00:00Z
      Dernière modification:         2026-12-05T21:03:41.326029Z
      Date d'expiration:             2027-12-31T12:00:00Z
      Registrar:                     Example Registrar
      Statut:                        actif

      [TECH_C]
      ID Contact:                    EX1
      Dernière modification:         2023-01-25T00:49:13.328706Z

      Serveur de noms:               ns1.example.test
      Serveur de noms:               ns2.example.test
    WHOIS
    "whois.nic.mq" => [<<~WHOIS, { domain: "example.mq", updated_on: "2025-12-19" }],
      This is JWhoisServer serving ccTLD tld;mq;gf;gp

      domain:     example.mq
      mntnr:      MNTNR1
      changed:    2025-12-19 00:00:00.0
      nameserver: ns1.example.test
      nameserver: ns2.example.test

      [holder]
      type:       ORGANISATION
      name:       Example Org
      changed:    2026-11-23 15:35:03.0
    WHOIS
    "whois.kg" => [<<~WHOIS, { domain: "example.kg", created_on: "2001-01-16", updated_on: "2026-03-03", expires_on: "2027-03-22" }],
      % This is the .kg ccTLD Whois server

      Domain EXAMPLE.KG (ACTIVE)

      Record created: Tue Jan 16 10:31:46 2001
      Record last updated on:  Tue Mar  3 21:02:44 2026
      Record expires on: Mon Mar 22 23:59:00 2027

      Name servers in the listed order:

      NS1.EXAMPLE.TEST
      NS2.EXAMPLE.TEST

    WHOIS
    # The server repeats the whole record.
    "whois.nic.tg" => [<<~WHOIS * 2, { domain: "example.tg", created_on: "2026-07-16", expires_on: "2027-08-12", registrar: "Example Registrar" }],
      Domain:.............example.tg
      Registrar:..........Example Registrar
      Activation:.........2026-07-16
      Expiration:.........2027-08-12
      Status:.............Activ&eacute;
      Name Server (DB):...ns1.example.test
      Name Server (DB):...ns2.example.test

      ----------------------------------------

    WHOIS
    "whois.trabis.gov.tr" => [<<~WHOIS, { domain: "example.com.tr", created_on: "2001-08-23", expires_on: "2027-08-22", registrar: "Example Registrar" }],
      ** Domain Name: example.com.tr
      Domain Status: Active

      ** Registrar:
      NIC Handle		: abc1
      Organization Name	: Example Registrar
      Address			: Example Street 1

      ** Domain Servers:
      ns1.example.test
      ns2.example.test

      ** Additional Info:
      Created on..............: 2001-Aug-23.
      Expires on..............: 2027-Aug-22.
    WHOIS
    "whois.nic.kz" => [<<~WHOIS, { domain: "example.kz", created_on: "1999-06-07", updated_on: "2012-11-28", expires_on: "2027-06-06", registrar: "KAZNIC" }],
      Domain Name............: example.kz

      Name Server............: ns1.example.test
      Name Server............: ns2.example.test

      Domain created.........: 1999-06-07 14:01:43 (GMT+0:00)
      Last modified..........: 2012-11-28 04:16:59 (GMT+0:00)
      Expiration date........: 2027-06-06 19:00:00 (GMT+0:00)
      Domain status..........: ok - Normal state.
      Registrar created......: KAZNIC
      Current Registrar......: KAZNIC
    WHOIS
    "whois.nic.ve" => [<<~WHOIS, { domain: "example.co.ve", created_on: "2003-03-05", expires_on: "2027-05-07", registrar: "NIC-VE" }],
      domain:       example.co.ve
      registrant:   CON000000001
      nsset:        DNS000000001
      registrar:    NIC-VE
      registered:   05.03.2003 20:00:00
      expire:       07.05.2027

      contact:      CON000000001
      org:          Example Org
      created:      04.08.2019 15:14:51
      changed:      24.04.2020 12:52:39

      nsset:        DNS000000001
      nserver:      ns1.example.test
      nserver:      ns2.example.test
      created:      08.08.2019 15:04:03
    WHOIS
    "whois.sk-nic.sk" => [<<~WHOIS, { domain: "example.sk", created_on: "2003-07-24", updated_on: "2026-06-22", expires_on: "2027-07-24" }],
      Domain:                       example.sk
      Created:                      2003-07-24
      Valid Until:                  2027-07-24
      Updated:                      2026-06-22
      Domain Status:                clientTransferProhibited, clientUpdateProhibited
      Nameserver:                   ns1.example.test
      Nameserver:                   ns2.example.test

      Domain registrant:            abc-1
      Name:                         Example Name
      Organization:                 Example Org
      Country Code:                 IE
      Authorised Registrar:         EXAM-0001
      Created:                      2019-06-07
      Updated:                      2019-06-07

      Registrar:                    EXAM-0001
      Name:                         Example Registrar
      Created:                      2018-06-27
      Updated:                      2026-12-01
    WHOIS
    "whois.ati.tn" => [<<~WHOIS, { domain: "example.tn", created_on: "2018-12-05" }],
      NIC Whois server for cTLDs : .tn
      All rights reserved

      Domain name.........: example.tn
      Details:
      Creation date.......: 05-12-2018 11:02:02 GMT+1
      Domain status.......: Active
      Registrar...........: EXAMPLE

      Owner Contact
      Name................: Example Org
      Address.............: Example Street 1

      dnssec..............: unsigned
      DNS servers
      Name................: ns1.example.test.
      Name................: ns2.example.test.
    WHOIS
    "whois.ua" => [<<~WHOIS, { domain: "example.com.ua", created_on: "2002-12-03", expires_on: "2027-12-03", registrar: "Example Registrar" }],
      % This is the Ukrainian Whois query server #I.

      domain:           example.com.ua
      dom-public:       NO
      mnt-by:           ua.example
      nserver:          ns1.example.test
      nserver:          ns2.example.test
      status:           clientDeleteProhibited
      created:          2002-12-04 00:00:00+02
      modified:         2026-11-02 12:27:25+02
      expires:          2027-12-04 00:00:00+02
      source:           UAEPP

      % Registrar:
      % ==========
      registrar:        ua.example
      organization:     Example Registrar
      url:              http://registrar.example
      country:          US
      source:           UAEPP
    WHOIS
    "whois.domain-registry.nl" => [<<~WHOIS, { domain: "example.nl", created_on: "1999-05-27", updated_on: "2025-04-18", registrar: "Example Registrar" }],
      Domain name: example.nl
      Status:      active

      Registrar:
         Example Registrar
         Example Street 1
         Example City

      DNSSEC:      no

      Domain nameservers:
         ns1.example.test
         ns2.example.test

      Creation Date: 1999-05-27

      Updated Date: 2025-04-18
    WHOIS
    "whois.punktum.dk" => [<<~WHOIS, { domain: "example.dk", created_on: "1999-01-10", expires_on: "2027-03-31", registrar: "Example Registrar" }],
      Domain:               example.dk
      DNS:                  example.dk
      Registered:           1999-01-10
      Expires:              2027-03-31
      Registrar:            Example Registrar
      Registration period:  1 year
      VID:                  no
      DNSSEC:               Unsigned delegation
      Status:               Active

      Nameservers
      Hostname:             ns1.example.test
      Hostname:             ns2.example.test
    WHOIS
    "whois.tld.ee" => [<<~WHOIS, { domain: "example.ee", created_on: "2010-07-04", expires_on: "2030-11-30", registrar: "Example Registrar" }],
      Search results may not be used for commercial, advertising, recompilation,
      repackaging, redistribution, reuse, obscuring or other similar activities.

      Estonia .ee Top Level Domain WHOIS server

      Domain:
      name:       example.ee
      status:     ok (paid and in zone)
      registered: 2010-07-04 04:21:15 +03:00
      changed:    2025-10-16 13:22:04 +03:00
      expire:     2030-11-30
      outzone:
      delete:

      Registrant:
      name:       Example Org
      country:    EE

      Registrar:
      name:       Example Registrar
      url:        http://registrar.example
      changed:    2026-10-13 17:37:07 +03:00

      Name servers:
      nserver:   ns1.example.test
      nserver:   ns2.example.test
      changed:   2010-11-29 14:05:00 +02:00


      Estonia .ee Top Level Domain WHOIS server
      More information at http://internet.ee
    WHOIS
    "whois1.nic.bi" => [<<~WHOIS, { domain: "example.bi", created_on: "2002-09-29", expires_on: "2027-09-29", registrar: "Example Registrar" }]
      Domain Name: example.bi
      Registry Domain ID: 1NIC-BI
      Registry WHOIS Server: whois.nic.bi
      Updated Date: 2026-10-23T12:32:40.793Z
      Creation Date: 2002-09-29T22:00:00.0Z
      Registry Expiry Date: 2027-09-29T22:00:00.0Z
      Registrar: Example Registrar
      Domain Status: clientRenewProhibited https://icann.org/epp#clientRenewProhibited
      Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
      Name Server: ns1.example.test
      Name Server: ns2.example.test
    WHOIS
  }

  records.each do |host, (body, expected)|
    it "reads the record of #{host}" do
      parser = parse(host, body)

      expect([parser.registered?, parser.available?]).to eq([true, false])
      expect(parser.nameservers.map { |ns| ns.name.chomp(".") }).to eq(%w[ns1.example.test ns2.example.test])
      expected.each do |property, value|
        actual = parser.public_send(property)
        actual = actual.getutc.strftime("%Y-%m-%d") if actual.is_a?(Time) && host == "whois.ua"
        actual = actual.strftime("%Y-%m-%d") if actual.is_a?(Time)
        actual = actual.name if property == :registrar
        expect(actual).to eq(value), "#{property}: #{actual.inspect}"
      end
    end
  end

  it "ignores the empty nameserver places of .uz" do
    parser = parse("whois.cctld.uz", <<~WHOIS)
         Domain Name: EXAMPLE.UZ
         Registrar: Example Registrar
         Name Server: ns1.example.test.
         Name Server: not.defined.
         Status: ACTIVE
         Creation Date: 13-Apr-2006

         Domain servers in listed order:
             ns1.example.test.
             not.defined.
             not.defined.

    WHOIS
    expect(parser.nameservers.map(&:name)).to eq(%w[ns1.example.test])
  end

  it "reads the free marker of .nl" do
    parser = parse("whois.domain-registry.nl", "example.nl is free\n")
    expect([parser.status, parser.available?, parser.registered?]).to eq([:available, true, false])
  end

  # nic.tf and amazon.tf are registered, and the server answers this.
  it "doesn't take the absence text of .tf as available" do
    parser = parse("whois.nic.tf", "%%\n%% NOT FOUND\n")
    expect([parser.status, parser.available?, parser.registered?]).to eq([:unknown, false, false])
  end

  # nic.rugby and world.rugby are registered, and the server answers this.
  it "doesn't take the absence text of .rugby as available" do
    parser = parse("whois.nic.rugby", "The queried object does not exist: DOMAIN NOT FOUND\n")
    expect([parser.status, parser.available?, parser.registered?]).to eq([:unknown, false, false])
  end
end
