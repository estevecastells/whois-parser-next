require_relative 'base'
require_relative 'registry_response_safety'

module Whois
  class Parsers

    # Parser for the registries that answer with the ICANN record and have no
    # parser of their own. {IcannHosts} lists their hosts.
    #
    # Everything outside of the shapes below is `:unknown`. A reply never
    # becomes available or registered by elimination.
    class BaseIcannRegistry < Base
      include RegistryResponseSafety

      # Lines that the registry platforms use to tell that a domain doesn't exist.
      ABSENCE = /^[ \t]*(?:
        domain[ ]not[ ]found\.? |
        not[ ]found\.? |
        no[ ]data[ ]found\.? |
        no[ ]matching[ ]record\.? |
        not[ ]found:[ ]\S+\.\S+ |
        %%[ ]not[ ]found |
        no[ ]match[ ]for[ ](?:domain[ ])?"[^"\s]+"\.? |
        this[ ]domain[ ]name[ ]has[ ]not[ ]been[ ]registered\.? |
        the[ ]domain[ ]has[ ]not[ ]been[ ]registered\.? |
        domain[ ]status:[ ]free |
        available[ \t]*\n\s*no[ ]information[ ]was[ ]found[ ]matching[ ]that[ ]query\. |
        the[ ]queried[ ]object[ ]does[ ]not[ ]exist |
        the[ ]queried[ ]object[ ]does[ ]not[ ]exist:[ ](?:\(search[ ]type\)[ ]domain[ ]\(search[ ]keyword\)[ ])?\S+\.\S+(?:[ ]\(no[ ]matching[ ]record\.\))? |
        the[ ]queried[ ]object[ ]does[ ]not[ ]exist:[ ]*(?:domain[ ]not[ ]found|no[ ]object[ ]found|no[ ]matching[ ]objects[ ]found) |
        >>>[ ]domain[ ]\S+[ ]is[ ]available[ ]for[ ]registration
      )[ \t]*$/ix

      # Lines that the registry platforms use for a name nobody can register.
      RESERVATION = /^[ \t]*(?:
        reserved[ ]domain[ ]name\b |
        this[ ]name[ ]is[ ]reserved\b |
        this[ ]name[ ]has[ ]been[ ]blocked\b |
        (?:>>>[ ])?this[ ]name[ ]is[ ]not[ ]available[ ]for[ ]registration\b
      ).*$/ix

      # The host doesn't serve the TLD (any more).
      UNSUPPORTED = /^[ \t]*(?:>>>[ ])?tld (?:is )?not supported\b/i

      # The domain name, in a line of its own or before the explanation.
      IDENTITY = /^[ \t]*Domain Name[ \t]*:[ \t]*(\S+)[ \t]*$/i


      # Whether the text for a missing domain proves that it is available. Some
      # servers send it for registered domains too, so a host is reliable only
      # after a real reply with a registration record. The status is `:unknown`
      # in the other hosts.
      class_attribute :absence_reliable
      self.absence_reliable = false

      property_not_supported :disclaimer

      property_supported :domain do
        icann_record ? icann_record.domain : content_for_scanner[IDENTITY, 1]&.downcase
      end

      property_supported :domain_id do
        icann_record&.domain_id
      end

      property_supported :status do
        if content_for_scanner.match?(UNSUPPORTED)
          :unknown
        elsif icann_record
          icann_record.sufficient? && !contradicted? ? :registered : :unknown
        elsif reserved?
          absence_markers.empty? ? :reserved : :unknown
        elsif absence_markers.one? && absence_reliable
          :available
        else
          :unknown
        end
      end

      property_supported :available? do
        status == :available
      end

      property_supported :registered? do
        status == :registered
      end

      property_supported :created_on do
        icann_record&.created_on
      end

      property_supported :updated_on do
        icann_record&.updated_on
      end

      property_supported :expires_on do
        icann_record&.expires_on
      end

      property_supported :registrar do
        icann_record&.registrar
      end

      property_supported :registrant_contacts do
        icann_record&.registrant_contact
      end

      property_supported :admin_contacts do
        icann_record&.admin_contact
      end

      property_supported :technical_contacts do
        icann_record&.technical_contact
      end

      property_supported :nameservers do
        icann_record&.nameservers
      end


      # NEWPROPERTY
      def reserved?
        !icann_record && content_for_scanner.match?(RESERVATION)
      end


      private

      def absence_markers
        content_for_scanner.scan(ABSENCE)
      end

      def contradicted?
        absence_markers.any? || content_for_scanner.match?(RESERVATION)
      end
    end

  end
end
