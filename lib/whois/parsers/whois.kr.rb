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

    # Parser for the whois.kr server.
    #
    # @note This parser is just a stub and provides only a few basic methods
    #   to check for domain availability and get domain status.
    #   Please consider to contribute implementing missing methods.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    class WhoisKr < Base
      include RegistrationShape

      property_matched :domain, /^Domain Name\s+:[ \t]*(\S+)/
      property_matched :registrar, /^Authorized Agency\s+:[ \t]*(.+?)[ \t]*(?:\(https?:.*\))?[ \t]*$/

      property_supported :status do
        if available?
          :available
        elsif restricted?
          :reserved
        else
          :registered
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /(?:^Above domain name is not registered to KRNIC|^The requested domain was not found in the Registry or Registrar’s WHOIS Server\.)/)
      end

      property_supported :registered? do
        !available? && !restricted?
      end


      property_supported :created_on do
        if content_for_scanner =~ /Registered Date\s+:\s+(.+)\n/
          parse_time(::Regexp.last_match(1))
        end
      end

      property_supported :updated_on do
        if content_for_scanner =~ /Last Updated Date\s+:\s+(.+)\n/
          parse_time(::Regexp.last_match(1))
        end
      end

      property_supported :expires_on do
        if content_for_scanner =~ /Expiration Date\s+:\s+(.+)\n/
          parse_time(::Regexp.last_match(1))
        end
      end

      property_supported :nameservers do
        content_for_scanner.scan(/^\w+ Name Server\n((?:.+\n)+)/).flatten.flat_map do |group|
          group.split(/^(?=\s*Host Name\s+:)/).filter_map do |entry|
            next unless (name = entry[/^\s*Host Name\s+:\s+(\S+)/, 1])

            Parser::Nameserver.new(name: name, ipv4: entry[/^\s*IP Address\s+:\s+(\S+)/, 1])
          end
        end
      end

      private

      # A name that only some registrants can ask for.
      def restricted?
        content_for_scanner.match?(/^This request domain name is restricted to specifically qualified registrants\b/)
      end

    end

  end
end
