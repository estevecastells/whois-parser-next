require_relative 'base_top1000_icann'
require_relative 'registry_absence'

module Whois
  class Parsers
    class WhoisNicHamburg < BaseTop1000Icann
      include RegistryAbsence
    end
  end
end
