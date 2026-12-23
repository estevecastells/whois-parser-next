#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base'
require_relative 'registry_response_safety'
require 'whois/scanners/whois.ati.tn.rb'


module Whois
  class Parsers

    # Parser for the whois.ati.tn server.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    class WhoisAtiTn < Base
      include Scanners::Scannable
      include RegistryResponseSafety

      self.scanner = Scanners::WhoisAtiTn


      property_supported :disclaimer do
        node("field:disclaimer")
      end


      property_supported :domain do
        node("Domain") || node("Domain name")
      end

      property_not_supported :domain_id


      property_supported :status do
        if available?
          :available
        elsif content_for_scanner.match?(/^Domain(?:\s+name)?\s*\.*\s*:/i)
          :registered
        else
          Whois::Parser.bug!(ParserError, "Unable to parse .tn response status.")
        end
      end

      property_supported :available? do
        content_for_scanner.match?(/^NO OBJECT FOUND!\s*$/i) || !!node("status:available")
      end

      property_supported :registered? do
        status == :registered
      end


      property_supported :created_on do
        parse_time(node("Acivated") || node("Creation date"))
      end

      property_not_supported :updated_on

      property_not_supported :expires_on


      property_supported :registrar do
        node("Registrar") do |value|
          Parser::Registrar.new(
            :id           => nil,
            :name         => value
          )
        end
      end

      property_supported :registrant_contacts do
        build_contact("Owner", Parser::Contact::TYPE_REGISTRANT)
      end

      property_supported :admin_contacts do
        build_contact("Admin.", Parser::Contact::TYPE_ADMINISTRATIVE)
      end

      property_supported :technical_contacts do
        build_contact("Tech.", Parser::Contact::TYPE_TECHNICAL)
      end


      property_supported :nameservers do
        if (section = node("DNS servers"))
          build_nameservers(Array.wrap(section["Name"]).join("\n"))
        else
          build_nameservers(Array.wrap(node("NameServers")).join("\n"))
        end
      end


      private

      SECTIONS = {
        "Owner"  => "Owner Contact",
        "Admin." => "Administrativ contact",
        "Tech."  => "Technical contact",
      }.freeze

      def build_contact(element, type)
        if (section = node(SECTIONS.fetch(element)))
          return build_section_contact(section, type)
        end

        node("#{element} Name") do
          Parser::Contact.new(
            type:         type,
            name:         node("#{element} Name"),
            address:      node("#{element} Address"),
            phone:        node("#{element} Tel"),
            fax:          node("#{element} Fax"),
            email:        node("#{element} Email"),
            created_on:   node("#{element} Created") { |value| parse_time(value) },
            updated_on:   node("#{element} Updated") { |value| parse_time(value) }
          )
        end
      end

      def build_section_contact(section, type)
        Parser::Contact.new(
          type:    type,
          name:    [section["First name"], section["Name"]].filter_map(&:presence).join(" "),
          address: [section["Address"], section["address2"]].filter_map(&:presence).join("\n"),
          city:    section["City"].presence,
          state:   section["stateProvince"].presence,
          zip:     section["Zip code"].presence,
          country: section["Country"].presence,
          phone:   section["Phone"].presence,
          fax:     section["Fax"].presence,
          email:   section["Email"].presence
        )
      end

    end

  end
end
