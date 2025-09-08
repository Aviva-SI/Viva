"use client"

import { motion } from "framer-motion"
import { Card } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { 
  Database, 
  Search, 
  Bot, 
  Shield, 
  Gauge,
  CheckCircle2,
  AlertTriangle,
  Activity
} from "lucide-react"

export function CapabilitiesSection() {
  const capabilities = [
    {
      icon: Database,
      title: "Threat Intelligence Ingestion",
      description: "Automated ingestion and normalization of global threat data",
      features: [
        "CVE/NVD/CWE integration",
        "MITRE ATT&CK & ATLAS mapping", 
        "OWASP Top 10 coverage",
        "Real-time feed processing"
      ],
      metric: "100% Coverage",
      metricDesc: "of public vulnerability databases"
    },
    {
      icon: Search,
      title: "Autonomous Attack Simulation",
      description: "Multi-agent systems simulate known and novel attack patterns",
      features: [
        "Web application DAST",
        "API security testing",
        "LLM adversarial probing",
        "Mobile app analysis"
      ],
      metric: ">90%",
      metricDesc: "Day-Zero attack detection"
    },
    {
      icon: Shield,
      title: "Auto-Mitigation Engine",
      description: "Intelligent deployment of defensive measures across your infrastructure",
      features: [
        "WAF rule generation",
        "API gateway policies",
        "Cloud security groups",
        "Staged rollout & rollback"
      ],
      metric: ">80%",
      metricDesc: "auto-mitigation success"
    },
    {
      icon: Activity,
      title: "Continuous Defense Loop",
      description: "Self-improving defensive posture through recursive learning",
      features: [
        "Attack path correlation",
        "Risk-based prioritization",
        "Automated verification",
        "Feedback-driven improvement"
      ],
      metric: "<5%",
      metricDesc: "false positive rate"
    }
  ]

  return (
    <section id="capabilities" className="py-24 bg-muted/30">
      <div className="container mx-auto px-6">
        <motion.div
          initial={{ opacity: 0, y: 30 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8 }}
          viewport={{ once: true }}
          className="text-center mb-16"
        >
          <h2 className="text-4xl md:text-5xl font-bold mb-6">
            Core <span className="gradient-text">Capabilities</span>
          </h2>
          <p className="text-xl text-muted-foreground max-w-3xl mx-auto">
            From threat intelligence to autonomous response, Viva's comprehensive platform 
            delivers end-to-end protection against sophisticated cyber attacks.
          </p>
        </motion.div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
          {capabilities.map((capability, index) => (
            <motion.div
              key={index}
              initial={{ opacity: 0, y: 20 }}
              whileInView={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.6, delay: index * 0.1 }}
              viewport={{ once: true }}
            >
              <Card className="p-8 h-full bg-card/80 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300 group">
                <div className="flex items-start gap-6">
                  <div className="flex-shrink-0">
                    <div className="w-16 h-16 rounded-2xl bg-tech-accent/10 flex items-center justify-center group-hover:scale-110 transition-transform duration-300">
                      <capability.icon className="w-8 h-8 text-tech-accent" />
                    </div>
                  </div>
                  
                  <div className="flex-1">
                    <h3 className="text-xl font-bold mb-3 group-hover:text-tech-accent transition-colors">
                      {capability.title}
                    </h3>
                    <p className="text-muted-foreground mb-6 leading-relaxed">
                      {capability.description}
                    </p>
                    
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mb-6">
                      {capability.features.map((feature, featureIndex) => (
                        <div key={featureIndex} className="flex items-center gap-2">
                          <CheckCircle2 className="w-4 h-4 text-tech-accent flex-shrink-0" />
                          <span className="text-sm text-foreground">{feature}</span>
                        </div>
                      ))}
                    </div>
                    
                    <div className="flex items-center gap-4 pt-4 border-t border-border/50">
                      <Badge variant="secondary" className="bg-tech-accent/10 text-tech-accent border-tech-accent/20">
                        <Gauge className="w-3 h-3 mr-1" />
                        {capability.metric}
                      </Badge>
                      <span className="text-sm text-muted-foreground">
                        {capability.metricDesc}
                      </span>
                    </div>
                  </div>
                </div>
              </Card>
            </motion.div>
          ))}
        </div>
      </div>
    </section>
  )
}