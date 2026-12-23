module Whois
  class Parsers

    # Reads the key/value registration record defined by the ICANN RDDS
    # specification (`Domain Name:`, `Registry Domain ID:`, ...).
    #
    # Registries keep migrating to this layout, usually without notice and on
    # the same host. {Base} uses this reader to answer the properties that the
    # layout known by a host parser can't find in such a record.
    #
    # It only ever describes a registration: an absent, reserved, blocked or
    # throttled reply is not a record.
    class IcannRecord

      LINE = /^[ \t]*([A-Za-z][A-Za-z0-9 \/]*?)[ \t]*:[ \t]*(.*?)[ \t]*$/
      # The free text following the record.
      FOOTER = /^[ \t]*(?:>>>|URL of the ICANN|For more information on|TERMS OF USE\b|NOTICE:|DISCLAIMER\b)/i
      # At least one of these has a value in every registration record.
      EVIDENCE = ["Registry Domain ID", "Domain ID", "Creation Date", "Registrar", "Sponsoring Registrar"].freeze

      # EPP status codes (RFC 5731, RFC 3915) of a registered domain.
      STATUSES = %w[
        ok active inactive addperiod autorenewperiod renewperiod transferperiod redemptionperiod
        pendingcreate pendingdelete pendingrenew pendingrestore pendingtransfer pendingupdate
        clientdeleteprohibited clienthold clientrenewprohibited clienttransferprohibited clientupdateprohibited
        serverdeleteprohibited serverhold serverrenewprohibited servertransferprohibited serverupdateprohibited
      ].freeze

      PROPERTIES = {
        domain: :domain, domain_id: :domain_id,
        created_on: :created_on, updated_on: :updated_on, expires_on: :expires_on,
        registrar: :registrar, nameservers: :nameservers,
        registrant_contacts: :registrant_contact, admin_contacts: :admin_contact, technical_contacts: :technical_contact
      }.freeze

      # Text that contradicts a registration when it comes with a record.
      CONTRADICTION = /\b(?:not found|no match|no (?:data|object|entries|matching)|does not exist|not registered|is available|(?:is|status:) free|reserved|cannot be registered|limit exceeded|denied|restricted)\b|^[ \t]*(?:available|free)\b|status:[ \t]*(?:available|deleted|unknown)\b/i

      # @return [IcannRecord, nil] nil if content is not a registration record.
      def self.read(content)
        record = new(content)
        record if record.registered?
      end

      # Bilingual labels, e.g. `域名(Domain Name): example.公益`.
      BILINGUAL_LABEL = /^[^\x00-\x7F][^\n:]*\(([A-Za-z][A-Za-z0-9 \/]*)\)(?=[ \t]*:)/

      def initialize(content)
        @values = {}
        content = content.gsub(BILINGUAL_LABEL, '\1') if content.encoding == Encoding::UTF_8 && content.valid_encoding?
        start = content =~ /^[ \t]*Domain Name[ \t]*:[ \t]*\S/i
        return unless start

        @head = content[0...start]
        body = content[start..]
        footer = body =~ FOOTER
        body = body[0...footer] if footer
        # A value like `Registrar: Reserved for non-billable transactions` says
        # nothing about the domain.
        @prose = body.gsub(LINE) { |line| ::Regexp.last_match(1).match?(/status/i) ? line : "" }
        body.scan(LINE) { |key, value| (@values[key.downcase] ||= []) << value unless value.empty? }
      end

      def registered?
        !domain.nil? && domain.include?(".") && EVIDENCE.any? { |key| value(key) }
      end

      # Whether the record describes a registration: one domain, a known status
      # and two or more of the fields that only a registered domain has.
      def sufficient?
        @values.fetch("domain name").uniq.size == 1 && known_statuses? &&
          [domain_id, created_on, expires_on, value("Registrar", "Sponsoring Registrar")].compact.size >= 2 &&
          !@prose.match?(CONTRADICTION)
      end

      # Whether the record is enough, on its own, to tell that the domain is
      # registered: one of each identifying field, at least a known status and
      # nothing that contradicts it. {Base} doesn't revise the verdict of the
      # host parser with anything less than that.
      def conclusive?
        [["Domain Name"], ["Registry Domain ID"], ["Creation Date"], ["Registrar", "Sponsoring Registrar"]].all? do |keys|
          keys.sum { |key| @values.fetch(key.downcase, []).size } == 1
        end &&
          !created_on.nil? && created_on <= Time.now + 86_400 &&
          known_statuses? && !@head.match?(CONTRADICTION) && !@prose.match?(CONTRADICTION)
      end

      def statuses
        @values.fetch("domain status", []).map { |value| value[/\A[A-Za-z]+/].to_s.downcase }
      end

      def known_statuses?
        statuses.any? && statuses.all? { |status| STATUSES.include?(status) }
      end

      def domain
        value("Domain Name")&.downcase
      end

      def domain_id
        value("Registry Domain ID", "Domain ID")
      end

      def created_on
        time("Creation Date", "Created Date", "Created On")
      end

      def updated_on
        time("Updated Date", "Last Updated On")
      end

      # The expiration date in the registry prevails over the registrar one.
      def expires_on
        time("Registry Expiry Date", "Registrar Registration Expiration Date", "Expiration Date", "Expiry Date")
      end

      def registrar
        name = value("Registrar", "Sponsoring Registrar", "Registrar Name")
        return unless name

        Parser::Registrar.new(
          id:           value("Registrar IANA ID", "Sponsoring Registrar IANA ID", "Registrar ID"),
          name:         name,
          organization: name,
          url:          value("Registrar URL")
        )
      end

      def nameservers
        @values.fetch("name server", []).grep(/\A\S+\.\S/).map do |line|
          name, *ips = line.split(/[\s,]+/)
          Parser::Nameserver.new(
            name: name.downcase.chomp("."),
            ipv4: ips.find { |ip| ip.match?(/\A\d+(?:\.\d+){3}\z/) },
            ipv6: ips.find { |ip| ip.include?(":") }
          )
        end
      end

      def registrant_contact
        contact("Registrant", Parser::Contact::TYPE_REGISTRANT)
      end

      def admin_contact
        contact("Admin", Parser::Contact::TYPE_ADMINISTRATIVE)
      end

      def technical_contact
        contact("Tech", Parser::Contact::TYPE_TECHNICAL)
      end


      private

      def value(*keys)
        keys.each do |key|
          values = @values.fetch(key.downcase, nil)
          return values.first if values&.any?
        end
        nil
      end

      def time(*keys)
        Base.parse_time(value(*keys))
      end

      def contact(role, type)
        attributes = {
          id:           value("Registry #{role} ID", "#{role} ID"),
          name:         value("#{role} Name"),
          organization: value("#{role} Organization", "#{role} Organisation"),
          address:      @values.fetch("#{role} street".downcase, nil)&.join("\n"),
          city:         value("#{role} City"),
          zip:          value("#{role} Postal Code"),
          state:        value("#{role} State/Province"),
          country_code: value("#{role} Country"),
          phone:        phone(role, "Phone"),
          fax:          phone(role, "Fax"),
          email:        value("#{role} Email")
        }
        Parser::Contact.new(type: type, **attributes) if attributes.values_at(:id, :name, :organization, :country_code).any?
      end

      def phone(role, kind)
        [value("#{role} #{kind}"), value("#{role} #{kind} Ext")].compact.join(" ext: ").presence
      end

    end

  end
end
