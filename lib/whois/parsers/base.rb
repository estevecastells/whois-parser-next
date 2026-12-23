#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require 'time'
require_relative '../parser/contact'
require_relative '../parser/registrar'
require_relative '../parser/nameserver'
require_relative '../scanners/scannable'
require_relative 'icann_record'


module Whois
  class Parsers

    # Represents the abstract base parser class for all
    # server-specific parser implementations.
    #
    # NOTE. This class is for the most part auto-generated via meta programming.
    # This is the reason why RDoc can't detect and document all available methods.
    #
    # @abstract
    #
    class Base

      # Spanish and Portuguese month abbreviations that differ from the English
      # ones understood by Time.parse, as published by e.g. whois.mx.
      LOCALIZED_MONTHS = {
        "ene" => "Jan", "fev" => "Feb", "abr" => "Apr", "mai" => "May",
        "ago" => "Aug", "set" => "Sep", "out" => "Oct", "dic" => "Dec", "dez" => "Dec"
      }.freeze

      LOCALIZED_MONTH_PATTERN = /(?<=\d[-\/. ])(?:#{LOCALIZED_MONTHS.keys.join('|')})(?=[-\/. ]\d)/i

      # Whether a conclusive {IcannRecord} proves the registration in the hosts
      # of this parser. Enable it in parsers without a rule of their own to
      # recognize a registered domain.
      class_attribute :icann_record_verdict
      self.icann_record_verdict = false

      class_attribute :_properties
      self._properties = {}

      # Returns the status for the +property+ passed as symbol.
      #
      # @param  [Symbol] property
      # @return [Symbol, nil]
      #
      # @example Undefined property
      #   property_state(:disclaimer)
      #   # => nil
      #
      # @example Defined property
      #   property_register(:disclaimer, Parser::PROPERTY_STATE_SUPPORTED) {}
      #   property_state(:disclaimer)
      #   # => :supported
      #
      def self.property_state(property)
        _properties[property]
      end

      # Check if the +property+ passed as symbol
      # is registered in the registry for current parser.
      #
      # @param  [Symbol] property
      # @param  [Symbol] status
      # @return [Boolean]
      #
      # @example Not-registered property
      #   property_state?(:disclaimer)
      #   # => false
      #
      # @example Registered property
      #   property_register(:disclaimer) {}
      #   property_state?(:disclaimer)
      #   # => true
      #
      def self.property_state?(property, status = :any)
        if status == :any
          _properties.key?(property)
        else
          _properties[property] == status
        end
      end

      # Registers a <tt>property</tt> in the registry.
      #
      # @param  [Symbol] property
      # @param  [Symbol] status
      #
      # @return [void]
      #
      def self.property_register(property, status)
        self._properties = _properties.merge({ property => status })
      end


      # Registers a <tt>property</tt> as "not implemented"
      # and defines the corresponding private _property_PROPERTY method.
      #
      # A "not implemented" property always raises a <tt>AttributeNotImplemented</tt> error
      # when the property method is called.
      #
      # @param  [Symbol] property
      # @return [void]
      #
      # @example Defining a not implemented property
      #   # Defines a not implemented property called :disclaimer.
      #   property_not_implemented(:disclaimer)
      #
      def self.property_not_implemented(property)
        property_register(property, Parser::PROPERTY_STATE_NOT_IMPLEMENTED)

        class_eval(<<-RUBY, __FILE__, __LINE__ + 1)
          def _property_#{property}(*args)
            raise AttributeNotImplemented
          end

          private :_property_#{property}
        RUBY
      end

      # Registers a <tt>property</tt> as "not supported"
      # and defines the corresponding private _property_PROPERTY method.
      #
      # A "not supported" property always raises a <tt>AttributeNotSupported</tt> error
      # when the property method is called.
      #
      # @param  [Symbol] property
      # @return [void]
      #
      # @example Defining an unsupported property
      #   # Defines an unsupported property called :disclaimer.
      #   property_not_supported(:disclaimer)
      #
      def self.property_not_supported(property)
        property_register(property, Parser::PROPERTY_STATE_NOT_SUPPORTED)

        class_eval(<<-RUBY, __FILE__, __LINE__ + 1)
          def _property_#{property}(*args)
            raise AttributeNotSupported
          end

          private :_property_#{property}
        RUBY
      end

      # Registers a <tt>property</tt> as "supported"
      # and defines the corresponding private _property_PROPERTY method.
      #
      # @param  [Symbol] property
      # @return [void]
      #
      # @example Defining a supported property
      #   # Defines a supported property called :disclaimer.
      #   property_supported(:disclaimer) do
      #     ...
      #   end
      #
      def self.property_supported(property, &block)
        property_register(property, Parser::PROPERTY_STATE_SUPPORTED)

        define_method("_property_#{property}", &block)
        private :"_property_#{property}"
      end

      # Registers a property with <tt>supported</tt> status whose value is the
      # first capture of the first pattern found in the response. The text
      # becomes a time, a registrar, the nameservers or a string depending on
      # the property.
      #
      # @param  [Symbol] property
      # @param  [Array<Regexp>] patterns
      # @return [void]
      #
      # @example
      #   property_matched :created_on, /^Registered On:[ \t]*(.+)$/
      #
      def self.property_matched(property, *patterns)
        property_supported(property) do
          pattern = patterns.find { |candidate| content_for_scanner.match?(candidate) }
          case property
          when :nameservers
            pattern ? content_for_scanner.scan(pattern).flat_map { |(text)| build_nameservers(text) } : []
          when :created_on, :updated_on, :expires_on
            parse_time(content_for_scanner[pattern, 1]) if pattern
          when :registrar
            Parser::Registrar.new(name: content_for_scanner[pattern, 1].strip) if pattern
          when :domain
            content_for_scanner[pattern, 1].strip.downcase if pattern
          else
            content_for_scanner[pattern, 1].strip if pattern
          end
        end
      end

      # Supports the properties of {IcannRecord} that the class doesn't support
      # yet. Use it at the end of the class when the host answers with ICANN
      # records.
      #
      # @return [void]
      #
      def self.icann_record_properties
        IcannRecord::PROPERTIES.each_key do |property|
          next if property_state?(property, Whois::Parser::PROPERTY_STATE_SUPPORTED)

          property_supported(property) { nil }
        end
      end

      # Checks if the <tt>property</tt> passed as symbol
      # is supported by the current parser.
      #
      # @param  [Symbol] property The name of the property to check.
      # @return [Boolean]
      #
      def property_supported?(property)
        self.class.property_state?(property, Parser::PROPERTY_STATE_SUPPORTED)
      end

      # Parses a timestamp, returning nil for invalid input
      #
      # @param  [String] timestamp The timestamp to parse
      # @return [Nil] if the timestamp can't be parsed
      # @return [Time]
      #
      def self.parse_time(timestamp)
        return unless timestamp.is_a?(String) && !timestamp.empty?

        timestamp = timestamp.gsub(LOCALIZED_MONTH_PATTERN) do |month|
          LOCALIZED_MONTHS.fetch(month.downcase)
        end

        # Time.parse silently replaces a year or a month it can't read with the
        # current one, turning an unreadable date into a wrong one.
        return unless Date._parse(timestamp).values_at(:year, :mon).all?

        Time.parse(timestamp).change(usec: 0)
      rescue ArgumentError
        nil
      end

      # @return [Whois::Record::Part] The part referenced by this parser.
      attr_reader :part

      # Initializes a new parser with given +part+.
      #
      # @param  [Whois::Record::Part] part
      #
      def initialize(part)
        @part = part
        @cached_properties = {}
      end


      # This is an internal method primary used as a common access point
      # to get the content to be parsed as a string.
      #
      # The main reason behind this method is because, in the past,
      # the internal representation of the data to be parsed changed
      # several times, and I always had to rewrite all single parsers
      # in order to reflect these changes.
      # Now, as far as the parser access the data via the content method,
      # there's no need to change each single implementation
      # in case the content source changes.
      #
      # That said, the only constraints about this method
      # is to return the data to be parsed as string.
      #
      # @return [String] The part body.
      def content
        part.body
      end

      # Check if the parser respond to +symbol+
      # and calls the method if defined.
      # The method referenced by the +symbol+
      # is supposed to be a question? method and to return a boolean.
      #
      # @param  [Symbol] symbol
      # @return [Boolean]
      #
      # @example
      #   is(:response_throttled?)
      #   # => true
      #
      # @api private
      def is(symbol)
        respond_to?(symbol) && send(symbol)
      end

      # @api private
      def validate!
        raise ResponseIsThrottled   if is(:response_throttled?)
        raise ResponseIsUnavailable if is(:response_unavailable?)
      end


      # @!group Properties

      Parser::PROPERTIES.each do |property|
        class_eval(<<-RUBY, __FILE__, __LINE__ + 1)
          def #{property}(*args)
            handle_property(:#{property}, *args)
          end
        RUBY

        property_not_implemented(property)
      end

      # @!endgroup


      # @!group Methods

      # Collects and returns all the available contacts.
      #
      # @return [Array<Parser::Contact>]
      #
      # @see Whois::Record#contacts
      # @see Whois::Parser#contacts
      #
      def contacts
        [:registrant_contacts, :admin_contacts, :technical_contacts].inject([]) do |contacts, property|
          contacts += send(property) if property_supported?(property)
          contacts
        end
      end

      # @!endgroup


      # @!group Response

      # Checks whether the content of this part is different than +other+.
      #
      # Comparing a WHOIS response is not as trivial as you may think.
      # WHOIS servers can inject into the WHOIS response strings
      # that changes at every request, such as the timestamp the request
      # was generated or the number of requests left for your current IP.
      #
      # These strings causes a simple equal comparison to fail even if
      # the registry data is the same.
      #
      # This method should provide a bulletproof way to detect
      # whether this record changed compared with +other+.
      #
      # @param  [Base] other The other parser instance to compare.
      # @return [Boolean]
      #
      # @see Whois::Record#changed?
      # @see Whois::Parser#changed?
      #
      def changed?(other)
        !unchanged?(other)
      end

      # The opposite of {#changed?}.
      #
      # @param  [Base] other The other parser instance to compare.
      # @return [Boolean]
      #
      # @see Whois::Record#unchanged?
      # @see Whois::Parser#unchanged?
      #
      def unchanged?(other)
        unless other.is_a?(self.class)
          raise(ArgumentError, "Can't compare `#{self.class}' with `#{other.class}'")
        end

        equal?(other) ||
        content_for_scanner == other.content_for_scanner
      end


      # Checks whether this is an incomplete response.
      #
      # @return [Boolean]
      #
      # @abstract This method is just a stub.
      #           Define it in your parser class.
      #
      # @see Whois::Record#response_incomplete?
      # @see Whois::Parser#response_incomplete?
      #
      def response_incomplete?
      end

      # Checks whether this is a throttle response.
      #
      # @return [Boolean]
      #
      # @abstract This method is just a stub.
      #           Define it in your parser class.
      #
      # @see Whois::Record#response_throttled?
      # @see Whois::Parser#response_throttled?
      #
      def response_throttled?
      end

      # Checks whether this response contains a message
      # that can be reconducted to a "WHOIS Server Unavailable" status.
      #
      # Some WHOIS servers returns error messages
      # when they are experiencing failures.
      #
      # @return [Boolean]
      #
      # @abstract This method is just a stub.
      #           Define it in your parser class.
      #
      # @see Whois::Record#response_unavailable?
      # @see Whois::Parser#response_unavailable?
      #
      def response_unavailable?
      end

      # Let them be documented
      undef response_incomplete?
      undef response_throttled?
      undef response_unavailable?

      # @!endgroup


      protected

      def content_for_scanner
        @content_for_scanner ||= content.to_s.gsub(/\r\n/, "\n")
      end

      def cached_properties_fetch(key)
        if !@cached_properties.key?(key)
          @cached_properties[key] = yield
        end
        @cached_properties[key]
      end


      private

      def typecast(value, type)
        if Array == type
          Array.wrap(value)
        else
          value
        end
      end

      # @param  [String] text One nameserver for each line, with or without
      #         its IP addresses.
      # @return [Array<Whois::Parser::Nameserver>]
      def build_nameservers(text)
        text.lines.filter_map do |line|
          name, *ips = line.sub(/\A\s*-/, "").strip.split(/[\s,()\[\]]+/)
          next unless name&.include?(".")

          Parser::Nameserver.new(
            name: name.downcase.chomp("."),
            ipv4: ips.find { |ip| ip.match?(/\A\d+(?:\.\d+){3}\z/) },
            ipv6: ips.find { |ip| ip.include?(":") }
          )
        end
      end

      def parse_time(timestamp)
        self.class.parse_time(timestamp)
      end

      def handle_property(property, *args)
        unless property_supported?(property)
          return send(:"_property_#{property}", *args)
        end

        cached_properties_fetch(property) do
          validate!
          value = property_value(property, *args)

          case property.to_s
          when /_contacts$/, "nameservers"
            typecast(value, Array)
          else
            value
          end
        end
      end

      # Asks the parser of the host first. If the response is an ICANN record,
      # that record answers what the host parser couldn't read in it.
      def property_value(property, *args)
        value = begin
          send(:"_property_#{property}", *args)
        rescue ParserError
          raise unless icann_record&.conclusive?

          # Only the verdict properties count: the answer can't depend on which
          # property was read first.
          @unreadable = true if %i[status available? registered?].include?(property)
          nil
        end
        return value unless icann_record

        case property
        when :registered?
          value || registered_in_icann_record?
        when :available?
          value.nil? && @unreadable ? false : value
        when :status
          [nil, [], :unknown].include?(value) && registered_in_icann_record? ? :registered : value
        when *IcannRecord::PROPERTIES.keys
          return value unless (value.nil? || value == []) && !@completing

          # A host parser can use the property to tell whether the domain is
          # registered, so don't ask for both at the same time.
          @completing = true
          begin
            registered? ? icann_record.public_send(IcannRecord::PROPERTIES[property]) : value
          ensure
            @completing = false
          end
        else
          value
        end
      end

      # The verdict of the host parser is final, unless it can't read the
      # response or it has no way to recognize a registration at all.
      def registered_in_icann_record?
        (@unreadable || self.class.icann_record_verdict) && icann_record.conclusive?
      end

      def icann_record
        return @icann_record if defined?(@icann_record)

        @icann_record = IcannRecord.read(content_for_scanner)
      end

    end

  end
end
