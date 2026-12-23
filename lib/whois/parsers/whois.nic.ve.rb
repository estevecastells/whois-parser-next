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
    # = whois.nic.ve parser
    #
    # Parser for the whois.nic.ve server.
    #
    # NOTE: This parser is just a stub and provides only a few basic methods
    # to check for domain availability and get domain status.
    # Please consider to contribute implementing missing methods.
    # See WhoisNicIt parser for an explanation of all available methods
    # and examples.
    #
    class WhoisNicVe < Base
      include RegistryResponseSafety

      property_matched :nameservers, /Servidor\(es\) de Nombres de Dominio:[ \t]*\n+((?:[ \t]*-?[ \t]*\S.*\n)+)/, /^nserver:[ \t]*(\S.*)$/

      property_matched :domain, /^domain:[ \t]*(\S+)/, /^[ \t]*Nombre de Dominio:[ \t]*(\S+)/i
      property_matched :created_on, /Fecha de Creacion: (.+)$/, /^registered:[ \t]*(.+)$/
      property_matched :updated_on, /Ultima Actualizacion: (.+)$/, /\A(?:.*\n)*?domain:.*\n(?:\S.*\n)*?changed:[ \t]*(.+)$/
      property_matched :expires_on, /Fecha de Vencimiento: (.+)$/, /^expire:[ \t]*(.+)$/
      property_matched :registrar, /^registrar:[ \t]*(\S.*)$/

      property_supported :status do
        if content_for_scanner =~ /Estatus del dominio: (.+?)\n/
          case ::Regexp.last_match(1).downcase
          when "activo"
            :registered
          when "suspendido"
            :inactive
          else
            Whois::Parser.bug!(ParserError, "Unknown status `#{::Regexp.last_match(1)}'.")
          end
        elsif content_for_scanner.match?(/^domain:\s*\S+/i)
          :registered
        elsif available?
          :available
        else
          Whois::Parser.bug!(ParserError, "Unable to parse .ve response status.")
        end
      end

      property_supported :available? do
        !!(content_for_scanner =~ /No match for "(.+?)"/) ||
          !!(content_for_scanner =~ /^%ERROR:101:\s+no entries found\s*$/i)
      end

      property_supported :registered? do
        [:registered, :inactive].include?(status)
      end


      # NEWPROPERTY
      # def suspended?
      # end

    end

  end
end
