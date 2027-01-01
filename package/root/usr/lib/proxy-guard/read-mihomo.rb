# Private parser output: listener metadata and the first inbound account only.
# The caller stores this in root-only RAM files; nodes and arbitrary YAML are excluded.
require 'yaml'
path = ARGV.fetch(0)
raise 'profile too large' if File.size(path) > 8 * 1024 * 1024
source = File.binread(path, 8 * 1024 * 1024 + 1)
raise 'profile too large' if source.bytesize > 8 * 1024 * 1024
data = YAML.safe_load(source, permitted_classes: [], permitted_symbols: [], aliases: true)
raise 'invalid profile' unless data.is_a?(Hash)
# Aliases are common in valid profiles. Only copy scalar fields into a
# new, fixed-depth tree. Never stringify a YAML container or follow aliases
# recursively. Charge the exact JSON bytes before storing any output.
def project(row, names)
  return {} unless row.is_a?(Hash)
  names.each_with_object({}) do |name, out|
    out[name] = scalar(row[name]) if row.key?(name)
  end
end

def scalar(value)
  case value
  when String
    raise 'listener field too large' if value.bytesize > 16384 || !value.valid_encoding?
  when Integer
    raise 'listener number too large' if value.bit_length > 63
  when TrueClass, FalseClass, NilClass
  else raise 'invalid listener field'
  end
  value
end

def entries(row, key)
  value = row[key]
  return [] if value.nil?
  return [value] if key == 'authentication' && value.is_a?(String)
  raise 'invalid listener list' unless value.is_a?(Array)
  value
end

out = project(data, %w[port socks-port mixed-port redir-port tproxy-port])
out['dns'] = project(data['dns'], %w[enable listen])
out['tun'] = project(data['tun'], %w[enable device])
out['authentication'] = entries(data, 'authentication').take(1).map { |item| scalar(item) }
out['listeners'] = entries(data, 'listeners').take(64).map do |row|
  raise 'invalid listener' unless row.is_a?(Hash)
  listener = project(row, %w[name type port device udp])
  first = entries(row, 'users').first
  if first
    raise 'invalid account' unless first.is_a?(Hash)
    listener['users'] = [project(first, %w[username password])]
  end
  listener
end

def append_json(buffer, value)
  raise 'listener metadata too large' if buffer.bytesize + value.bytesize > 16383
  buffer << value
end

def encode_json(value, buffer)
  case value
  when Hash, Array
    object = value.is_a?(Hash)
    append_json(buffer, object ? '{' : '[')
    value.each_with_index do |item, i|
      append_json(buffer, ',') unless i.zero?
      if object
        encode_json(item[0], buffer)
        append_json(buffer, ':')
        item = item[1]
      end
      encode_json(item, buffer)
    end
    append_json(buffer, object ? '}' : ']')
  when String
    escaped = value.gsub(/["\\\x00-\x1f]/) { |char| ['"', '\\'].include?(char) ? '\\' + char : format('\\u%04x', char.ord) }
    append_json(buffer, '"' + escaped + '"')
  when Integer, TrueClass, FalseClass then append_json(buffer, value.to_s)
  when NilClass then append_json(buffer, 'null')
  else raise 'unsupported listener metadata'
  end
end
buffer = +''
encode_json(out, buffer)
puts buffer
