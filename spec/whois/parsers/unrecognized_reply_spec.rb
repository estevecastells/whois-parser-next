require 'spec_helper'
require 'whois/parsers/icann_hosts'

# No parser may turn a reply without a registration record, or without the text
# of its registry for a missing domain, into a verdict.
describe Whois::Parsers, "unrecognized replies" do
  replies = {
    "an empty reply" => "",
    "a blank reply" => "\n\n",
    "a rate limit" => "Query rate limit exceeded. Please try again later.\n",
    "a quota" => "% Quota exceeded\n",
    "a denial" => "Access denied\n",
    "a client refusal" => "Requests of this client are not permitted.\n",
    "a web page" => "<html><head><title>502 Bad Gateway</title></head><body>error</body></html>\n",
    "unrelated text" => "lorem ipsum dolor sit amet\n",
    "a refused connection" => "Connection refused\n",
    "an internal error" => "Internal server error: try later\n",
    "a busy server" => "Server is busy now, please try again later.\n",
    "an unsupported TLD" => "TLD is not supported.\n",
    "a header without a record" => "% WHOIS server\n% Rights restricted by copyright.\n\n",
    "an invalid query" => "Invalid query\n",
    "a maintenance notice" => "This service is temporarily unavailable due to maintenance\n"
  }.freeze

  folder = File.expand_path("../../../lib/whois/parsers", __dir__)
  # The shared files have no dot in the name, except for the hosts.
  hosts = Dir[File.join(folder, "*.*.rb")].map { |file| File.basename(file, ".rb") }.sort + Whois::Parsers::IcannHosts::HOSTS

  verdict = lambda do |parser, property|
    parser.public_send(property)
  rescue SystemStackError
    :stack_overflow
  rescue StandardError
    nil
  end

  it "covers every host" do
    expect(hosts.size).to be > 900
  end

  replies.each do |name, body|
    it "has no verdict for #{name}" do
      wrong = hosts.reject do |host|
        parser = Whois::Parser.parser_klass(host).new(Whois::Record::Part.new(body: body, host: host))
        status = verdict.call(parser, :status)
        ![:registered, :available, :stack_overflow].include?(status) &&
          !verdict.call(parser, :registered?) && !verdict.call(parser, :available?)
      end
      expect(wrong).to eq([])
    end
  end
end
