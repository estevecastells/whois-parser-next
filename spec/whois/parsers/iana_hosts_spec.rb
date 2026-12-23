require 'spec_helper'
require 'csv'
require 'open3'
require 'tmpdir'
require 'whois/parsers/icann_hosts'

# The dated CSV files are the source of the generated list of hosts.
describe Whois::Parsers::IcannHosts do
  root = File.expand_path("../../..", __dir__)
  hosts_csv = File.join(root, "docs/audits/data/iana-whois-hosts-2026-12-23.csv")
  observations_csv = File.join(root, "docs/audits/data/live-whois-observations-2026-12-23-port43.csv")

  let(:observations) { CSV.read(observations_csv, headers: true) }

  it "leaves no WHOIS host published by IANA without a parser" do
    hosts = CSV.read(hosts_csv, headers: true).map { |row| row["whois_host"].to_s.strip }.reject(&:empty?).uniq
    missing = hosts.reject do |host|
      Whois::Parser.parser_klass(host)
    rescue LoadError
      false
    end

    expect(hosts.size).to be > 500
    expect(missing).to eq([])
  end

  it "is up to date with its sources" do
    Dir.mktmpdir do |folder|
      output = File.join(folder, "icann_hosts.rb")
      _, error, status = Open3.capture3("ruby", File.join(root, "scripts/build_icann_hosts.rb"), hosts_csv, observations_csv, output)

      expect(status).to be_success, error
      expect(File.read(output)).to eq(File.read(File.join(root, "lib/whois/parsers/icann_hosts.rb")))
    end
  end

  it "trusts the absences only of hosts with an observed record" do
    observed = observations.select { |row| row["outcome"] == "record" }.map { |row| row["whois_host"] }

    expect(described_class::RELIABLE - observed).to eq([])
    expect(Whois::Parser.parser_klass("whois.nic.rugby").absence_reliable).to eq(false)
  end

  it "has observations without false verdicts, errors or reply text" do
    expect(observations.headers).to eq(%w[tld domain whois_host parser outcome registered_elsewhere fields_compared fields_differing fields_empty observed_on])
    expect(observations.map { |row| row["outcome"] }).not_to include("conflict", "error")
    expect(observations.map { |row| row["domain"] }.tally.values.max).to eq(1)
  end
end
