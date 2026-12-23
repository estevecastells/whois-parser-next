#!/usr/bin/env ruby
# frozen_string_literal: true

# Asks the WHOIS host of each pending TLD for a registered and a likely
# unregistered name, over TCP port 43, and saves the replies for
# scripts/validate_live_whois.rb. The RDAP server of the TLD, if there is one,
# is the second source.
#
#   ruby scripts/collect_live_whois.rb \
#     --hosts docs/audits/data/iana-whois-hosts-2026-12-23.csv \
#     --observations docs/audits/data/live-whois-observations-2026-12-23.csv \
#     --output tmp/whois-replies.ndjson
#
# A TLD is pending while the observations don't have both a record and an
# absence. Many hosts share the address of a registry platform, so the hosts with
# an address in common are one server here: the queries to it are sequential,
# with a pause between them, and stop at the first refusal or rate limit, or
# after two failed connections in a row. Don't use it to get around the limits
# of a registry.
#
# Run it again to continue: the names in the output are not asked for again.
# Keep the output out of the repository, since it can have personal data.

require 'csv'
require 'fileutils'
require 'json'
require 'net/http'
require 'optparse'
require 'socket'
require 'time'
require 'timeout'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'whois-parser'

class LiveCollector
  ABSENT_LABEL = 'zq7xabsent'
  MAX_BYTES = 262_144
  # The servers that need more than the name to answer with the domain record.
  QUERIES = {
    'whois.denic.de' => '-T dn,ace %s',
    'whois.jprs.jp' => '%s/e',
    'whois.nic.name' => 'domain = %s',
    'whois.verisign-grs.com' => 'domain %s'
  }.freeze
  REFUSAL = /(?:limit|quota|rate) (?:was |is |has been )?exceeded|exceeded .{0,40}(?:limit|quota|rate)|too many (?:requests|queries|connections)|access (?:is |has been )?denied|not (?:permitted|authori[sz]ed)|blacklisted|try again later/i
  UNSUPPORTED = /\btld (?:is )?not supported\b/i
  Refused = Class.new(StandardError)

  def self.pending(hosts, observations)
    seen = observations.group_by { |row| row['tld'] }
    hosts.reject { |row| row['whois_host'].to_s.strip.empty? }.flat_map do |row|
      rows = seen.fetch(row['tld'], [])
      outcomes = rows.map { |item| item['outcome'] }
      known = (rows.find { |item| item['registered_elsewhere'] == 'true' } || rows.first)&.[]('domain') || "nic.#{row['tld']}"
      suffix = known.split('.', 2).last
      names = []
      names << known unless outcomes.include?('record')
      names << "#{ABSENT_LABEL}.#{suffix}" unless outcomes.include?('absence')
      names.uniq.map { |name| { domain: name, host: row['whois_host'].strip, rdap: row['rdap_server'].to_s.strip } }
    end
  end

  def initialize(output:, pause: 5, limit: 60, threads: 8, port: 43, timeout: 15)
    @output = output
    @pause = pause
    @limit = limit
    @threads = threads
    @port = port
    @timeout = timeout
    @lock = Mutex.new
    @rdap_stopped = {}
  end

  # @return [Hash] the reason why the names of a host weren't all asked, by host.
  def run(items)
    done = File.exist?(@output) ? File.readlines(@output).map { |line| JSON.parse(line)['domain'] } : []
    queue = Queue.new
    servers(items.reject { |item| done.include?(item[:domain]) }).each { |group| queue << group }
    queue.close
    stopped = {}
    Array.new(@threads) do
      Thread.new do
        while (group = queue.pop)
          reasons = collect(group)
          @lock.synchronize { stopped.merge!(reasons) }
        end
      end
    end.each(&:join)
    stopped
  end

  private

  # @return [Array<Array>] the items of each server: the hosts that have any
  #   address in common, directly or through another host.
  def servers(items)
    groups = []
    items.group_by { |item| item[:host] }.each do |host, group|
      keys = addresses(host)
      shared, groups = groups.partition { |other, _| other.intersect?(keys) }
      groups << [shared.flat_map(&:first) | keys, shared.flat_map(&:last) + group]
    end
    groups.map(&:last)
  end

  # A host that doesn't resolve is a server of its own.
  def addresses(host)
    Addrinfo.getaddrinfo(host, @port, nil, :STREAM).map(&:ip_address).uniq
  rescue SocketError
    [host]
  end

  # Asks one server for the names of all its hosts.
  def collect(items)
    reasons = {}
    failures = 0
    items.each_with_index do |item, index|
      host = item[:host]
      return reasons.merge(skipped(items.drop(index), "stopped at #{@limit} queries")) if index == @limit

      sleep @pause if index.positive?
      begin
        raw = ask(host, item[:domain])
        failures = 0
      rescue SystemCallError, SocketError, IOError, Timeout::Error => e
        failures += 1
        reasons[host] = "#{e.class}: #{e.message}"[0, 120]
        return skipped(items.drop(index + 1), 'not asked, the server failed twice').merge(reasons) if failures == 2

        next
      end
      # A refusal is not saved, so that a later run asks for the name again.
      if refused?(host, raw)
        return skipped(items.drop(index + 1), 'not asked, the server refused or limited').merge(reasons, host => 'refused or limited')
      end

      save({ 'domain' => item[:domain], 'raw_whois' => raw }.merge(rdap(item)))
    end
    reasons
  end

  def skipped(items, reason)
    items.to_h { |item| [item[:host], reason] }
  end

  def ask(host, domain)
    Timeout.timeout(@timeout) do
      Socket.tcp(host, @port, connect_timeout: @timeout) do |socket|
        socket.write("#{format(QUERIES.fetch(host, '%s'), domain)}\r\n")
        text = +''
        while text.bytesize < MAX_BYTES && (chunk = socket.read(4096))
          text << chunk
        end
        text.force_encoding(Encoding::UTF_8)
        text.valid_encoding? ? text : text.force_encoding(Encoding::ISO_8859_1).encode(Encoding::UTF_8)
      end
    end
  end

  # The terms of use of many registries mention limits and denials, so the text
  # is a refusal only when it's short, or when the parser of the host says so.
  def refused?(host, raw)
    return false if raw.match?(UNSUPPORTED)
    return true if raw.bytesize < 600 && raw.match?(REFUSAL)

    Whois::Parser.parser_klass(host).new(Whois::Record::Part.new(body: raw, host: host)).status
    false
  rescue Whois::ResponseIsThrottled, Whois::ResponseIsUnavailable
    true
  rescue LoadError, StandardError
    false
  end

  # The second source. `registered` is nil if RDAP doesn't tell.
  def rdap(item)
    server = item[:rdap]
    return { 'registered' => nil } unless server.start_with?('https://') && !@rdap_stopped[server]

    response = get(URI.join(server.end_with?('/') ? server : "#{server}/", "domain/#{item[:domain]}"))
    case response.code
    when '200' then rdap_record(JSON.parse(response.body))
    when '404' then { 'registered' => false }
    else
      @rdap_stopped[server] = true if %w[403 429].include?(response.code)
      { 'registered' => nil }
    end
  rescue StandardError
    { 'registered' => nil }
  end

  def get(uri, redirects = 3)
    response = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: @timeout, read_timeout: @timeout) do |http|
      http.get(uri.request_uri, 'Accept' => 'application/rdap+json')
    end
    return response unless response.is_a?(Net::HTTPRedirection) && redirects.positive?

    target = URI.join(uri, response['Location'])
    target.scheme == 'https' ? get(target, redirects - 1) : response
  end

  def rdap_record(data)
    events = Array(data['events']).to_h { |event| [event['eventAction'], event['eventDate']] }
    registrar = Array(data['entities']).find { |entity| Array(entity['roles']).include?('registrar') }
    name = registrar && Array(registrar.dig('vcardArray', 1)).find { |field| field.first == 'fn' }&.last
    {
      'registered' => true,
      'created_date' => events['registration'],
      'updated_date' => events['last changed'],
      'expiry_date' => events['expiration'],
      'nameservers' => Array(data['nameservers']).filter_map { |server| server['ldhName'] },
      'registrar' => name
    }
  end

  def save(reply)
    @lock.synchronize { File.open(@output, 'a') { |file| file.puts(JSON.generate(reply)) } }
  end
end

if $PROGRAM_NAME == __FILE__
  options = { pause: 5, limit: 60 }
  paths = {}
  OptionParser.new do |parser|
    parser.on('--hosts CSV') { |value| paths[:hosts] = value }
    parser.on('--observations CSV') { |value| paths[:observations] = value }
    parser.on('--output FILE') { |value| options[:output] = value }
    parser.on('--pause SECONDS', Float, 'Between queries to one server (5, at least 2)') { |value| options[:pause] = [value, 2].max }
    parser.on('--limit QUERIES', Integer, 'For each server in a run (60)') { |value| options[:limit] = value }
    parser.on('--only TLDS', Array, 'Comma-separated TLDs') { |value| paths[:only] = value }
  end.parse!

  items = LiveCollector.pending(CSV.read(paths.fetch(:hosts), headers: true), CSV.read(paths.fetch(:observations), headers: true))
  items.select! { |item| paths[:only].include?(item[:domain].split('.').last) } if paths[:only]
  FileUtils.mkdir_p(File.dirname(options.fetch(:output)))
  warn "#{items.size} names in #{items.map { |item| item[:host] }.uniq.size} hosts"
  stopped = LiveCollector.new(**options).run(items)
  stopped.sort.each { |host, reason| warn "#{host}: #{reason}" }
  warn "#{File.exist?(options[:output]) ? File.foreach(options[:output]).count : 0} replies in #{options[:output]}, #{stopped.size} hosts not finished"
end
