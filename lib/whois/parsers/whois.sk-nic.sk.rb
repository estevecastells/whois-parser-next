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

    #
    # = whois.sk-nic.sk parser
    #
    # Parser for the whois.sk-nic.sk server.
    #
    # NOTE: This parser is just a stub and provides only a few basic methods
    # to check for domain availability and get domain status.
    # Please consider to contribute implementing missing methods.
    # See WhoisNicIt parser for an explanation of all available methods
    # and examples.
    #
    class WhoisSkNicSk < Base
      include RegistrationShape

      # == Values for Status
      #
      # @see https://www.sk-nic.sk/documents/stavy_domen.html
      # @see http://www.inwx.de/en/sk-domain.html
      #
      property_matched :domain, /^Domain(?:-name)?:?[ \t]+(\S+)[ \t]*$/i
      property_matched :created_on, /^Created:[ \t]+(.+)$/
      property_matched :updated_on, /^(?:Last-update|Updated:)[ \t]+(.+)$/
      property_matched :expires_on, /^(?:Valid-date|Valid Until:)[ \t]+(.+)$/
      property_matched :registrar, /^Registrar:.*\nName:[ \t]+(.+)$/

      property_supported :status do
        if content_for_scanner =~ /^Domain(?:-|\s+)status:?\s+(.+)\n/i
          case ::Regexp.last_match(1).downcase
          # The domain is registered and paid.
          when "dom_ok"
            :registered
          # The domain is registered and registration fee has to be payed (14 days).
          # Replacement 14-day period for domain payment.
          when "dom_ta"
            :registered
          # 28 days before the expiration of one year's notice is sent to the first call for an extension of domains.
          # The domain is still fully functional (14 days).
          when "dom_dakt"
            :registered
          # 14 days before the expiration of one year's notice is sent to the second call to the extension of domains.
          # The domain is still fully functional (14 days).
          when "dom_warn"
            :registered
          # The domain is expired and has not been renewed (14 days).
          when "dom_lnot"
            :registered
          when "dom_exp"
            :registered
          # The domain losts its registrar (28 days).
          when "dom_held"
            :redemption
          else
            # Current responses expose EPP status values instead of the
            # historical DOM_* values. Unknown values are not registration
            # evidence and must not fall through to :registered.
            epp_status = ::Regexp.last_match(1).split(',').map { |value| value.strip.downcase }
            if epp_status.all? do |value|
                 value.match?(/\A(?:ok|active|inactive|pending(?:create|delete|renew|transfer|update)|(?:client|server)(?:create|delete|hold|renew|transfer|update)(?:prohibited)?)\z/)
               end
              :registered
            else
              :unknown
            end
          end
        else
          :available
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /^(?:Not found|Domain not found)\.?\s*$/i)
      end

      property_supported :registered? do
        [:registered, :redemption].include?(status)
      end


      property_supported :nameservers do
        content_for_scanner.scan(/(?:dns_name|Nameserver:)\s+(.+)\n/i).flatten.map do |name|
          Parser::Nameserver.new(:name => name)
        end
      end

    end

  end
end
