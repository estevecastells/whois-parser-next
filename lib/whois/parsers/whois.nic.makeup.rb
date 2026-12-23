require_relative 'base_icann_compliant'
require_relative 'registry_absence'

module Whois
  class Parsers
    class WhoisNicMakeup < BaseIcannCompliant
      include RegistryAbsence
    end
  end
end
