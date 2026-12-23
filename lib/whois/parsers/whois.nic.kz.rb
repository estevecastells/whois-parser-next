#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base'
require_relative 'registration_shape'


module Whois
  class Parsers

    # Parser for the whois.nic.kz server.
    #
    # @note This parser is just a stub and provides only a few basic methods
    #   to check for domain availability and get domain status.
    #   Please consider to contribute implementing missing methods.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    class WhoisNicKz < Base
      include RegistrationShape

      property_matched :expires_on, /^Expiration date\.*:[ \t]*(\S.*)$/

      property_matched :registrar, /^Current Registrar\.*:[ \t]*(\S.*)$/i
      property_matched :domain, /^Domain Name\.*:[ \t]*(\S+)/

      property_supported :status do
        if content_for_scanner =~ /Domain status : ((.+\n)+)\s+\n/
          ::Regexp.last_match(1).split("\n").map { |value| value.split("-").first.strip }
        elsif content_for_scanner =~ /^Domain status\.+:\s*(.+)$/i
          [::Regexp.last_match(1).split("-").first.strip]
        else
          nil
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /Nothing found for this query/)
      end

      property_supported :registered? do
        !available?
      end


      property_supported :created_on do
        if content_for_scanner =~ /Domain created(?:\.+|):\s*(.+)\n/i
          parse_time(::Regexp.last_match(1))
        end
      end

      property_supported :updated_on do
        if content_for_scanner =~ /Last modified(?:\.+|)\s*:\s*(.+)\n/i && !(value = ::Regexp.last_match(1)).empty?
          parse_time(value)
        end
      end

      property_supported :nameservers do
        content_for_scanner.scan(/^(?:\w+ server|Name Server)\.+:\s*(.*)\n/i).flatten.map do |name|
          Parser::Nameserver.new(:name => name)
        end
      end

    end

  end
end
