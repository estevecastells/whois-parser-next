require 'spec_helper'
require 'timeout'

# Reads every property of every response fixture, also of those without an
# expectation file.
describe Whois::Parsers, "fixture replay" do
  root = File.expand_path("../../fixtures/responses", __dir__)
  documented = [Whois::AttributeNotImplemented, Whois::AttributeNotSupported, Whois::ResponseIsThrottled, Whois::ResponseIsUnavailable]

  Dir[File.join(root, "*")].select { |path| File.directory?(path) }.sort.each do |folder|
    host = File.basename(folder)
    klass = begin
      Whois::Parser.parser_klass(host)
    rescue LoadError
      next
    end

    it "reads the responses of #{host} without unexpected errors or opposite states" do
      problems = Dir[File.join(folder, "**", "*.txt")].sort.flat_map do |file|
        name = file.delete_prefix("#{folder}/")
        parser = klass.new(Whois::Record::Part.new(body: File.binread(file).force_encoding("UTF-8"), host: host))
        found = []
        values = Whois::Parser::PROPERTIES.to_h do |property|
          [property, Timeout.timeout(5) { parser.public_send(property) }]
        rescue *documented
          [property, nil]
        rescue Whois::ParserError
          # The .ch parser asks to report an ambiguous response.
          found << "#{name} #{property}: ParserError" unless name.end_with?("_ambiguous.txt")
          [property, nil]
        rescue StandardError, SystemStackError => e
          found << "#{name} #{property}: #{e.class} #{e.message.lines.first}"
          [property, nil]
        end
        found << "#{name}: registered and available" if values[:registered?] && values[:available?]
        found << "#{name}: status available, but registered" if values[:status] == :available && values[:registered?]
        found << "#{name}: status registered, but available" if values[:status] == :registered && values[:available?]
        found
      end
      expect(problems).to eq([])
    end
  end
end
