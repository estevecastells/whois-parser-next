require_relative 'base_icann_registry'

module Whois
  class Parsers

    # Reports as available the replies with one of the lines that the registry
    # platforms use for a missing domain ({BaseIcannRegistry::ABSENCE}).
    #
    # Include it only in the parsers of the hosts that returned a real record,
    # and never denied a registered domain. Some servers send the same text for
    # registered domains.
    module RegistryAbsence
      private

      def property_value(property, *args)
        value = super
        case property
        when :available? then value || registry_absence?
        when :status     then registry_absence? ? :available : value
        else value
        end
      end

      def registry_absence?
        text = content_for_scanner
        icann_record.nil? && text.scan(BaseIcannRegistry::ABSENCE).one? &&
          !text.match?(BaseIcannRegistry::RESERVATION) && !text.match?(BaseIcannRegistry::UNSUPPORTED)
      end
    end

  end
end
