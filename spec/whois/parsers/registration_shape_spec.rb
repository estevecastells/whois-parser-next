require 'spec_helper'
require 'whois/parsers/base'
require 'whois/parsers/registration_shape'

describe Whois::Parsers::RegistrationShape do
  # Like many host parsers: registered is whatever isn't available.
  let(:klass) do
    Class.new(Whois::Parsers::Base) do
      include Whois::Parsers::RegistrationShape

      property_supported(:status) { available? ? :available : :registered }
      property_supported(:available?) { content_for_scanner.match?(/^No match/) }
      property_supported(:registered?) { !available? }
    end
  end

  def parse(body)
    klass.new(Whois::Record::Part.new(body: body, host: "whois.example.test"))
  end

  it "keeps the verdict for a record, whatever its layout" do
    ["domain: example.test\nholder: Example\n", "[Domain Name] EXAMPLE.TEST\n[Status] Active\n",
     "domain.....: example.test\ncreated....: 2001-01-01\n", "Status: REQUESTED\n"].each do |body|
      expect([parse(body).status, parse(body).registered?]).to eq([:registered, true]), body
    end
  end

  it "keeps a recognized absence" do
    expect(parse("No match\n").status).to eq(:available)
    expect(parse("No match\n").available?).to eq(true)
  end

  it "withholds the verdict for other text" do
    ["", "Quota exceeded\n", "<html>\na: b\nc: d\n</html>\n",
     "Domain Name: a.test\n>>> This name is not available for registration:\n>>> Reason: restricted\n"].each do |body|
      expect([parse(body).status, parse(body).registered?, parse(body).available?]).to eq([:unknown, false, false]), body
    end
  end
end
