require 'spec_helper'
require 'csv'
require 'open3'
require 'socket'
require 'tmpdir'
require_relative '../../scripts/collect_live_whois'

describe LiveCollector do
  # A WHOIS server that answers with the block, and keeps the queries.
  def serve(&reply)
    server = TCPServer.new('127.0.0.1', 0)
    queries = []
    thread = Thread.new do
      loop do
        client = server.accept
        queries << client.gets.chomp
        client.write(reply.call(queries.last))
        client.close
      end
    rescue IOError
      nil
    end
    yield_result = [server.addr[1], queries]
    @servers = (@servers || []) << [server, thread]
    yield_result
  end

  after { (@servers || []).each { |server, thread| server.close; thread.kill } }

  def items(*names)
    names.map { |name| { domain: name, host: '127.0.0.1', rdap: '' } }
  end

  def collect(output, port, names)
    described_class.new(output: output, pause: 0, port: port, timeout: 2).run(items(*names))
  end

  it "saves the replies and doesn't ask for them again" do
    port, queries = serve { |name| "Domain Name: #{name}\r\nHolder: Jos\xE9\r\n".b }
    Dir.mktmpdir do |folder|
      output = File.join(folder, 'replies.ndjson')
      2.times { expect(collect(output, port, %w[a.test b.test])).to eq({}) }

      replies = File.readlines(output).map { |line| JSON.parse(line) }
      expect(queries).to eq(%w[a.test b.test])
      expect(replies.map { |reply| reply['domain'] }).to eq(%w[a.test b.test])
      expect(replies.first).to include('raw_whois' => "Domain Name: a.test\r\nHolder: José\r\n", 'registered' => nil)
    end
  end

  it "stops at the first refusal and doesn't save it" do
    port, queries = serve { |name| name == 'a.test' ? "Domain not found.\n" : "Query rate limit exceeded\n" }
    Dir.mktmpdir do |folder|
      output = File.join(folder, 'replies.ndjson')
      expect(collect(output, port, %w[a.test b.test c.test])).to eq('127.0.0.1' => 'refused or limited')
      expect(queries).to eq(%w[a.test b.test])
      expect(File.readlines(output).size).to eq(1)
    end
  end

  it "stops after two failed connections" do
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    server.close
    Dir.mktmpdir do |folder|
      stopped = collect(File.join(folder, 'replies.ndjson'), port, %w[a.test b.test c.test])
      expect(stopped.fetch('127.0.0.1')).to include('ECONNREFUSED')
    end
  end

  describe "hosts that share an address" do
    # Two names of the same local server, and one name for each.
    let(:shared) do
      [%w[a.test 127.0.0.1], %w[b.test localhost], %w[c.test 127.0.0.1], %w[d.test localhost]]
        .map { |name, host| { domain: name, host: host, rdap: '' } }
    end

    before do
      allow(Addrinfo).to receive(:getaddrinfo).and_call_original
      allow(Addrinfo).to receive(:getaddrinfo).with('localhost', anything, nil, :STREAM).and_return([Addrinfo.tcp('127.0.0.1', 43)])
    end

    def run(output, port, **options)
      described_class.new(output: output, port: port, timeout: 2, pause: 0, **options).run(shared)
    end

    it "asks them one at a time, with the pause between all the queries" do
      active = 0
      highest = 0
      times = []
      port, queries = serve do
        times << Process.clock_gettime(Process::CLOCK_MONOTONIC)
        highest = [highest, active += 1].max
        active -= 1
        "Domain not found.\n"
      end
      Dir.mktmpdir do |folder|
        expect(run(File.join(folder, 'replies.ndjson'), port, pause: 0.1)).to eq({})
      end
      expect(queries).to match_array(%w[a.test b.test c.test d.test])
      expect(highest).to eq(1)
      expect(times.each_cons(2).map { |before, after| after - before }).to all(be >= 0.09)
    end

    it "stops all of them when one refuses" do
      port, queries = serve { "Query rate limit exceeded\n" }
      Dir.mktmpdir do |folder|
        stopped = run(File.join(folder, 'replies.ndjson'), port)
        expect(stopped).to eq('127.0.0.1' => 'refused or limited', 'localhost' => 'not asked, the server refused or limited')
      end
      expect(queries).to eq(%w[a.test])
    end

    it "shares the limit of queries" do
      port, queries = serve { "Domain not found.\n" }
      Dir.mktmpdir do |folder|
        expect(run(File.join(folder, 'replies.ndjson'), port, limit: 3)).to eq('localhost' => 'stopped at 3 queries')
      end
      expect(queries.size).to eq(3)
    end

    it "joins the hosts related through another one, and keeps apart the rest" do
      addresses = { 'one' => %w[192.0.2.1], 'two' => %w[192.0.2.2], 'both' => %w[192.0.2.1 192.0.2.2], 'other' => %w[192.0.2.3] }
      collector = described_class.new(output: '/dev/null')
      allow(collector).to receive(:addresses) { |host| addresses.fetch(host) }
      groups = collector.send(:servers, addresses.keys.map { |host| { domain: "#{host}.test", host: host } })
      expect(groups.map { |group| group.map { |item| item[:host] }.sort }).to contain_exactly(%w[both one two], %w[other])
    end
  end

  it "asks only for what the observations lack" do
    hosts = CSV.parse("tld,whois_host,rdap_server\naa,whois.nic.aa,\nbb,whois.nic.bb,\ncc,,\ndd,whois.nic.dd,\n", headers: true)
    observations = CSV.parse(<<~DATA, headers: true)
      tld,domain,outcome,registered_elsewhere
      aa,google.com.aa,record,true
      bb,nic.bb,record,true
      bb,zq7xabsent.bb,absence,false
    DATA

    expect(described_class.pending(hosts, observations).map { |item| item[:domain] })
      .to eq(%w[zq7xabsent.com.aa nic.dd zq7xabsent.dd])
  end

  it "keeps the previous observations without a new reply" do
    root = File.expand_path('../..', __dir__)
    Dir.mktmpdir do |folder|
      path = ->(name) { File.join(folder, name) }
      File.write(path['hosts.csv'], "tld,whois_host,rdap_server\nrugby,whois.nic.rugby,\n")
      header = "tld,domain,whois_host,parser,outcome,registered_elsewhere,fields_compared,fields_differing,fields_empty,observed_on\n"
      kept = "rugby,old.rugby,whois.nic.rugby,WhoisNicRugby,record,true,domain,\"\",\"\",2026-01-01\n"
      File.write(path['previous.csv'], header + kept + "rugby,nic.rugby,whois.nic.rugby,,no_reply,true,,,,2026-01-01\n")
      File.write(path['replies.ndjson'], [
        { domain: 'nic.rugby', raw_whois: "The queried object does not exist: DOMAIN NOT FOUND\n", registered: true },
        { domain: 'old.rugby', raw_whois: '', registered: true }
      ].map(&:to_json).join("\n"))

      _, error, status = Open3.capture3('ruby', File.join(root, 'scripts/validate_live_whois.rb'), '--hosts', path['hosts.csv'],
                                        '--previous', path['previous.csv'], '--date', '2026-02-02', '--output', path['new.csv'], path['replies.ndjson'])
      expect(status).to be_success, error
      rows = CSV.read(path['new.csv'], headers: true).to_h { |row| [row['domain'], row.values_at('outcome', 'observed_on')] }
      expect(rows).to eq('nic.rugby' => %w[undecided 2026-02-02], 'old.rugby' => %w[record 2026-01-01])
    end
  end
end
