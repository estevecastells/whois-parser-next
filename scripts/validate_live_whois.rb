#!/usr/bin/env ruby
# frozen_string_literal: true

# Replays real WHOIS replies through the parser of the WHOIS host that IANA
# publishes for each TLD, and compares the result with the registration data
# that came with the reply (RDAP, or the structured data of the provider).
#
#   ruby scripts/validate_live_whois.rb \
#     --hosts docs/audits/data/iana-whois-hosts-2026-12-23.csv \
#     --date 2026-12-23 --output observations.csv replies.ndjson...
#
# Each line of the input is a JSON object with the keys domain, raw_whois,
# registered, created_date, updated_date, expiry_date, nameservers and
# registrar, or a batch item with that object in the result key. This script
# makes no request: get the replies with paced lookups, and keep them out of
# the repository, since they can have personal data.
#
# With --previous, the output keeps the rows of an earlier CSV for the domains
# without a new reply.
#
# The output has no reply text. The outcome of each row is one of:
#
#   record       the parser reports a registration, and so does the other source
#   absence      the parser reports that the domain is available
#   reserved     the registry reserves or blocks the name
#   refused      the parser reports a throttled or unavailable response
#   undecided    the parser can't tell the state from the reply
#   no_reply     the lookup returned no WHOIS text
#   error        the parser raised an unexpected exception
#   conflict     the parser and the other source report opposite states
#   no_parser    the host has no parser
#
# fields_empty has the fields that the parser doesn't read and that the other
# source doesn't give either, so the comparison can't tell whether the reply has
# them. Look at these replies by hand.
#
# Exits with 1 if there is any error, or a registration reported for a domain
# that isn't registered.

require 'csv'
require 'json'
require 'optparse'
require 'time'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'whois-parser'

Encoding.default_external = Encoding::UTF_8

module LiveValidation
  HEADERS = %w[tld domain whois_host parser outcome registered_elsewhere fields_compared fields_differing fields_empty observed_on].freeze
  DATES = { created_on: 'created_date', updated_on: 'updated_date', expires_on: 'expiry_date' }.freeze
  # Sources differ in the time zone and in the update of the record.
  TOLERANCE = 2 * 86_400

  Refused = [Whois::ResponseIsThrottled, Whois::ResponseIsUnavailable].freeze
  Unsupported = [Whois::AttributeNotImplemented, Whois::AttributeNotSupported].freeze

  module_function

  def parser_for(host, body)
    klass = Whois::Parser.parser_klass(host)
    klass.new(Whois::Record::Part.new(body: body, host: host))
  rescue LoadError
    nil
  end

  def outcome(parser, registered)
    if parser.registered?
      registered == false ? 'conflict' : 'record'
    elsif parser.available?
      registered ? 'conflict' : 'absence'
    else
      parser.status == :reserved ? 'reserved' : 'undecided'
    end
  rescue *Refused
    'refused'
  rescue StandardError
    'error'
  end

  # @return [Array<Array>] the names compared and the names that differ.
  def compare(parser, reply)
    compared = []
    differing = []
    check = lambda do |name, expected, &same|
      next if expected.nil? || expected == [] || expected == ''

      value = begin
        parser.public_send(name)
      rescue *Unsupported
        nil
      end
      compared << name
      differing << name unless same.call(value)
    end

    check.call(:domain, reply['domain']) { |value| value.to_s.casecmp?(reply['domain']) }
    DATES.each do |name, key|
      time = begin
        Time.parse(reply[key].to_s)
      rescue ArgumentError
        nil
      end
      check.call(name, time) { |value| value && (value - time).abs <= TOLERANCE }
    end
    nameservers = Array(reply['nameservers']).map { |name| name.to_s.downcase.chomp('.') }.uniq.sort
    check.call(:nameservers, nameservers) { |value| Array(value).map { |ns| ns.name.to_s.downcase.chomp('.') }.sort == nameservers }
    check.call(:registrar, reply['registrar']) { |value| value && (value.name || value.id) }
    [compared, differing]
  end

  def empty_fields(parser)
    [:domain, *DATES.keys, :nameservers, :registrar].select do |name|
      value = parser.public_send(name)
      value.nil? || value == []
    rescue *Unsupported
      true
    end
  end

  # Every property must return a value or one of the documented exceptions.
  def unexpected_exception(parser)
    Whois::Parser::PROPERTIES.each do |property|
      parser.public_send(property)
    rescue *Refused, *Unsupported
      next
    rescue StandardError => e
      return "#{property}: #{e.class}: #{e.message.lines.first.to_s.strip[0, 100]}"
    end
    nil
  end

  def row(reply, host, date)
    domain = reply.fetch('domain').downcase
    raw = reply['raw_whois'].to_s
    base = [domain.split('.').last, domain, host]
    return [*base, nil, 'no_reply', reply['registered'], nil, nil, nil, date] if raw.strip.empty?

    parser = parser_for(host, raw)
    return [*base, nil, 'no_parser', reply['registered'], nil, nil, nil, date] unless parser

    outcome = outcome(parser, reply['registered'])
    if (exception = unexpected_exception(parser))
      warn "#{domain}: #{exception}"
      outcome = 'error'
    end
    compared, differing = outcome == 'record' ? compare(parser, reply) : [[], []]
    empty = outcome == 'record' ? empty_fields(parser) - compared : []
    [*base, parser.class.name.split('::').last, outcome, reply['registered'], compared.join(' '), differing.join(' '), empty.join(' '), date]
  end
end

if $PROGRAM_NAME == __FILE__
  options = {}
  OptionParser.new do |parser|
    parser.on('--hosts CSV') { |value| options[:hosts] = value }
    parser.on('--date DATE') { |value| options[:date] = value }
    parser.on('--previous CSV') { |value| options[:previous] = value }
    parser.on('--output CSV') { |value| options[:output] = value }
  end.parse!

  hosts = CSV.read(options.fetch(:hosts), headers: true).to_h { |row| [row['tld'], row['whois_host'].to_s] }
  replies = {}
  ARGF.each_line do |line|
    item = JSON.parse(line)
    reply = item['result'] || item
    replies[reply['domain'].downcase] = reply if reply['domain']
  end

  rows = replies.values.map { |reply| LiveValidation.row(reply, hosts[reply['domain'].split('.').last.downcase].to_s, options.fetch(:date)) }
  if options[:previous]
    replied = rows.reject { |row| row[4] == 'no_reply' }.map { |row| row[1] }
    kept = CSV.read(options[:previous], headers: true).reject { |row| replied.include?(row['domain']) }
    rows.reject! { |row| kept.any? { |old| old['domain'] == row[1] } }
    rows += kept.map { |row| row.fields.map { |value| { 'true' => true, 'false' => false }.fetch(value, value) } }
  end
  csv = CSV.generate_line(LiveValidation::HEADERS) + rows.sort_by { |row| row[0, 2] }.map { |row| CSV.generate_line(row) }.join
  options[:output] ? File.write(options[:output], csv) : print(csv)

  tally = rows.map { |row| row[4] }.tally
  records = rows.select { |row| row[4] == 'record' }
  warn "#{rows.size} domains, #{rows.map(&:first).uniq.size} TLDs: #{tally.sort.map { |name, count| "#{name} #{count}" }.join(', ')}"
  warn "#{records.count { |row| row[7].to_s.empty? }} of #{records.size} records match in every compared field"
  exit 1 if tally['error'] || rows.any? { |row| row[4] == 'conflict' && row[5] == false }
end
