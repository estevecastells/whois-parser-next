#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base_cocca'
require_relative 'registry_absence'


module Whois
  class Parsers

    # Parser for the whois.nic.as server.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    class WhoisNicAs < Base
      include RegistryAbsence

      property_supported :status do
        if available?
          :available
        elsif registered_evidence?
          :registered
        else
          :unknown
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /^NOT FOUND\s*$/i) ||
          !!(content_for_scanner =~ /^The queried object does not exist: No Object Found\s*$/i)
      end

      property_supported :registered? do
        status == :registered
      end


      property_supported :created_on do
        nil # TODO
      end

      property_not_supported :updated_on

      property_supported :expires_on do
        nil # TODO
      end


      property_supported :nameservers do
        if content_for_scanner =~ /Name servers:\n((.+\n)+)\n/
          ::Regexp.last_match(1).strip.split("\n").map do |line|
            name, ipv4, ipv6 = line.strip.split(/\s+/)
            Parser::Nameserver.new(name: name, ipv4: ipv4, ipv6: ipv6)
          end
        end
      end

      icann_record_properties

      private

      def registered_evidence?
        content_for_scanner.match?(/^Domain Name:\s+\S+/i) ||
          content_for_scanner.match?(/^Domain:\s*\n\s*\S+/i)
      end

    end

  end
end
