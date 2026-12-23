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

    # = whois.nic.lv parser
    #
    # Parser for the whois.nic.lv server.
    #
    # NOTE: This parser is just a stub and provides only a few basic methods
    # to check for domain availability and get domain status.
    # Please consider to contribute implementing missing methods.
    # See WhoisNicIt parser for an explanation of all available methods
    # and examples.
    #
    class WhoisNicLv < Base
      include RegistryResponseSafety

      property_matched :domain, /^Domain:[ \t]*(\S+)/
      property_matched :updated_on, /^Changed:[ \t]*(.+)$/
      property_matched :registrar, /^\[Registrar\][ \t]*\n(?:(?!\[|Name:).*\n)*Name:[ \t]*(\S.*)$/

      property_supported :status do
        if available?
          :available
        elsif content_for_scanner.match?(/^Domain:\s*\S+/i)
          :registered
        else
          :unknown
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /Status: free/)
      end

      property_supported :registered? do
        status == :registered
      end


      property_not_supported :created_on

      property_not_supported :expires_on


      property_supported :nameservers do
        content_for_scanner.scan(/Nserver:\s+(.+)\n/).flatten.map do |name|
          Parser::Nameserver.new(:name => name)
        end
      end

    end

  end
end
