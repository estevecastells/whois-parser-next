require_relative 'base'

module Whois
  module Scanners

    # Scanner for the whois.ati.tn record.
    class WhoisAtiTn < Base

      self.tokenizers += [
          :skip_empty_line,
          :scan_available,
          :scan_disclaimer,
          :scan_section,
          :scan_keyvalue,
      ]


      tokenizer :scan_available do
        if @input.skip(/^(?:Domain (.+) not found|NO OBJECT FOUND!)/)
          @ast["status:available"] = true
        end
      end

      # The current layout groups the contacts and the nameservers under a
      # heading and repeats the same keys in each group.
      tokenizer :scan_section do
        if @input.scan(/^(Owner Contact|Administrativ contact|Technical contact|DNS servers)[ \t]*\n/)
          @tmp["_section"] = @input[1]
        end
      end

      tokenizer :scan_disclaimer do
        if @input.match?(/^All rights reserved/)
          @ast["field:disclaimer"] = _scan_lines_to_array(/(.+)\n/).join("\n")
        end
      end

      # Reads the keys padded with dots of the current layout.
      tokenizer :scan_keyvalue do
        # A repeated key must reach the base tokenizer without its dots, to be
        # added to the previous values.
        if @input.scan(/([^\n:]+?)\.*[ \t]*:(.*?)(?:\n|\z)/)
          key, value = @input[1].strip, @input[2].strip
          target = @tmp["_section"] ? (@ast[@tmp["_section"]] ||= {}) : @ast
          target[key] = target.key?(key) ? Array.wrap(target[key]) << value : value
        end
      end

    end

  end
end
