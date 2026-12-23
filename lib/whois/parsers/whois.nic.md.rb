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

    #
    # = whois.nic.md parser
    #
    # Parser for the whois.nic.md server.
    #
    class WhoisNicMd < Base
      include RegistryResponseSafety

      property_matched :created_on, /^(?:Created|Registered on):[ \t]*(.+)$/
      property_matched :expires_on, /^(?:Expiration date|Expires on):[ \t]*(.+)$/
      property_matched :nameservers, /^Name ?server:[ \t]*(\S.*)$/i

      property_not_supported :disclaimer


      property_supported :domain do
        if content_for_scanner =~ /Domain\s+name:\s+(.+?)\n/i
          ::Regexp.last_match(1)
        end
      end

      property_not_supported :domain_id


      property_supported :status do
        if available?
          :available
        elsif content_for_scanner.match?(/^Domain\s+name:\s+\S+/i) &&
              content_for_scanner.match?(/^(?:Domain state|Created):\s+\S+/i)
          :registered
        else
          :unknown
        end
      end

      property_supported :available? do
        content = content_for_scanner.strip
        content == "No match for" ||
          content.match?(/^No entries found \[\s*No match for\s*\]\s*$/i)
      end

      property_supported :registered? do
        status == :registered
      end


      property_not_supported :updated_on

      property_not_supported :registrar


      property_supported :registrant_contacts do
        if content_for_scanner =~ /Registrant:\s+(.+?)\n/
          Parser::Contact.new(
              :type => Parser::Contact::TYPE_REGISTRANT,
              :name => ::Regexp.last_match(1)
          )
        end
      end

      property_not_supported :admin_contacts

      property_not_supported :technical_contacts


    end

  end
end
