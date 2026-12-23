#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base'
require_relative 'registry_response_safety'


module Whois
  class Parsers

    # Parser for the whois.co.ug server.
    #
    # @note This parser is just a stub and provides only a few basic methods
    #   to check for domain availability and get domain status.
    #   Please consider to contribute implementing missing methods.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    # @author Simone Carletti <weppos@weppos.net>
    # @author Moritz Heidkamp <moritz.heidkamp@bevuta.com>
    #
    class WhoisCoUg < Base
      include RegistryResponseSafety

      property_matched :created_on, /^Registered(?: On)?:[ \t]*(.+)$/
      property_matched :updated_on, /^Updated:[ \t]*(.+)$/
      property_matched :expires_on, /^(?:Expiry|Expires On):[ \t]*(.+)$/

      property_supported :domain do
        if content_for_scanner =~ /^\s*Domain name:\s+(.+)$/i
          ::Regexp.last_match(1).strip.downcase
        end
      end

      property_supported :status do
        if content_for_scanner =~ /^Status:\s+(.+?)\n/
          case ::Regexp.last_match(1).downcase
          when 'active'
            :registered
          when 'unconfirmed'
            :registered
          else
            Whois::Parser.bug!(ParserError, "Unknown status `#{::Regexp.last_match(1)}'.")
          end
        elsif available?
          :available
        else
          :unknown
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /^% No entries found for the selected source/ ||
          content_for_scanner =~ /^\s*>>> Domain not Found$/i)
      end

      property_supported :registered? do
        status == :registered
      end


      property_supported :nameservers do
        content_for_scanner.scan(/Nameserver:\s+(.+)\n/).flatten.map do |name|
          Parser::Nameserver.new(:name => name.downcase)
        end
      end

    end

  end
end
