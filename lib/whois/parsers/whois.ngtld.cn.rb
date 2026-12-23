require_relative 'base_reserved_registry'
require_relative 'registry_absence'

module Whois
  class Parsers
    class WhoisNgtldCn < BaseReservedRegistry
      include RegistryAbsence
    end
  end
end
