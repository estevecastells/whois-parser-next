module Whois
  class Parsers

    # Withholds the verdict of the parsers that answer with a default one to any
    # text that they don't recognize.
    #
    # An empty reply, an error, a refusal or a web page is not evidence that a
    # domain is registered or available. Include this module in the parsers
    # whose rule for one of the states is only that it isn't the other one.
    module RegistrationShape
      # A field of a registration record, e.g. `Status: active`,
      # `[Name Server] ns1.example.jp` or `created.....: 2001-01-01`.
      RECORD_FIELD = /^[ \t]*(?:[^\s:%#;*<>][^:\n]{0,60}:[ \t]*\S|\[[^\]\n]+\][ \t]*\S|[^\s.%#;*<>\n][^.\n]{0,40}\.{2,}:?[ \t]*\S)/
      STATUS_FIELD = /^[ \t]*(?:domain[ \t]+)?status:[ \t]*\S/i
      # CoCCA registries echo the domain with the reason why it can't be looked up
      # or registered.
      NOT_A_RECORD = /^[ \t]*(?:>>>[ \t]*)?(?:this name is not available for registration|tld (?:is )?not supported|domain status:[ \t]*no object found)\b/i
      RECORD_LINE = /^[ \t]*[^\s%;]/
      DOMAIN_NAME = /(?<![\w.@\/-])(?:[a-z0-9][a-z0-9-]*\.)+[a-z][a-z0-9-]+\b/i

      # The other statuses describe a domain that isn't registered.
      SHAPED_STATUSES = %i[registered expired redemption inactive].freeze


      private

      def property_value(property, *args)
        value = super
        case property
        when :registered?
          value && registration_shape?
        when :status
          if value == :available
            absence_denied? ? :unknown : value
          elsif SHAPED_STATUSES.include?(value) && !registration_shape?
            :unknown
          else
            value
          end
        else
          value
        end
      end

      # Whether the response looks like a registration record.
      def registration_shape?
        return @registration_shape if defined?(@registration_shape)

        text = content_for_scanner.scrub
        fields = text.scan(RECORD_FIELD).size
        @registration_shape = !text.lstrip.start_with?("<") && !text.match?(NOT_A_RECORD) && (
          fields >= 2 || text.match?(STATUS_FIELD) ||
          (text.match?(DOMAIN_NAME) && (fields == 1 || text.lines.grep(RECORD_LINE).size >= 4)) ||
          (respond_to?(:reserved?) && !!reserved?)
        )
      end

      # Whether the parser reports an available status for a response in which
      # it doesn't recognize the absence of the domain.
      def absence_denied?
        return false if @checking_absence

        @checking_absence = true
        begin
          send(:_property_available?) == false
        ensure
          @checking_absence = false
        end
      end
    end

  end
end
