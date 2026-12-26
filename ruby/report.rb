# Qodora Cyber Defense Lab - Ruby rule engine + executive report (stdlib only)
# Usage: ruby ruby/report.rb   -> reads data/report.json, writes data/EXECUTIVE_REPORT.md
# Designed and developed by Shiboshree Roy.
require 'json'

root = File.expand_path('..', __dir__)
report_path = File.join(root, 'data', 'report.json')
abort 'No data/report.json yet. Run: python python/lab.py demo' unless File.exist?(report_path)
r = JSON.parse(File.read(report_path))

# Rule engine: weighted findings -> priority actions
actions = []
(r.dig('host_scan', 'findings') || []).each do |f|
  actions << { priority: 1, text: "Port #{f['port']}: #{f['issue']}" }
end
(r.dig('log_analysis', 'alerts') || []).each do |a|
  actions << { priority: a['severity'] == 'high' ? 1 : 2,
               text: "#{a['type']} from #{a['source_ip']} (#{a['failed_in_window']} failures) - #{a['action']}" }
end
if r.dig('typosquat', 'risk') && r['typosquat']['risk'] != 'low'
  actions << { priority: 2, text: "Typosquat risk #{r['typosquat']['risk']}: #{r['typosquat']['domain']} looks like #{r.dig('typosquat', 'closest', 'trusted')}" }
end
actions << { priority: 3, text: 'Enable MFA on every admin account.' }
actions << { priority: 3, text: 'Keep automatic updates ON (OS, browser, Laravel/PHP).' }
actions.sort_by! { |a| a[:priority] }

grade = case r['defense_score']
        when 90..100 then 'A - strong'
        when 75..89 then 'B - good, fix findings'
        when 55..74 then 'C - needs hardening'
        else 'D - urgent hardening needed'
        end

md = <<~MD
  # Qodora Cyber Defense Lab - Executive Report
  Generated: #{r['generated_at']} | Designed and developed by Shiboshree Roy

  ## Defense score: #{r['defense_score']}/100 (#{grade})
  Total findings: #{r['total_findings']}

  ## Priority actions
  #{actions.map { |a| "- [P#{a[:priority]}] #{a[:text]}" }.join("\n")}

  ## Open ports on this machine (real localhost scan)
  #{(r.dig('host_scan', 'open_ports') || []).map { |p| "- #{p['port']}/tcp #{p['service']}" }.join("\n")}
  #{'(none found)' if (r.dig('host_scan', 'open_ports') || []).empty?}

  ## Algorithms used
  #{(r['algorithms_used'] || []).map { |a| "- #{a}" }.join("\n")}
MD

out = File.join(root, 'data', 'EXECUTIVE_REPORT.md')
File.write(out, md)
puts md
puts "Saved: #{out}"
