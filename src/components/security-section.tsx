"use client"

import { motion } from "framer-motion"
import { Card } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { 
  Lock, 
  Eye, 
  FileText, 
  Shield, 
  Users, 
  AlertTriangle,
  CheckCircle,
  Zap
} from "lucide-react"

export function SecuritySection() {
  const securityFeatures = [
    {
      icon: Lock,
      title: "Enterprise-Grade Security",
      description: "Built with security-first architecture and zero-trust principles",
      items: [
        "mTLS encryption across all services",
        "Multi-tenant isolation with strict boundaries", 
        "SOC 2 Type II compliance ready",
        "RBAC/ABAC access controls"
      ]
    },
    {
      icon: Eye,
      title: "Complete Transparency", 
      description: "Full audit trails and explainable AI for regulatory compliance",
      items: [
        "Immutable audit logs (WORM storage)",
        "Real-time SIEM integration",
        "Detailed attack path visualization",
        "Compliance framework mapping"
      ]
    },
    {
      icon: FileText,
      title: "Consent & Governance",
      description: "Ethical AI with explicit consent and legal safeguards",
      items: [
        "Explicit authorization requirements",
        "Scope and rate limiting",
        "Kill-switch for immediate shutdown",
        "PII redaction and data protection"
      ]
    },
    {
      icon: Users,
      title: "Human-in-the-Loop",
      description: "Intelligent automation with human oversight and control",
      items: [
        "Staged rollout with approval gates",
        "Manual override capabilities",
        "Expert review workflows", 
        "Customizable risk thresholds"
      ]
    }
  ]

  const complianceStandards = [
    "SOC 2 Type II",
    "ISO 27001", 
    "NIST Framework",
    "GDPR Ready",
    "HIPAA Compatible",
    "PCI DSS"
  ]

  return (
    <section id="security" className="py-24 relative overflow-hidden">
      {/* Background pattern */}
      <div className="absolute inset-0 tech-grid opacity-20" />
      
      <div className="container mx-auto px-6 relative">
        <motion.div
          initial={{ opacity: 0, y: 30 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8 }}
          viewport={{ once: true }}
          className="text-center mb-16"
        >
          <h2 className="text-4xl md:text-5xl font-bold mb-6">
            <span className="gradient-text">Security</span> & Compliance First
          </h2>
          <p className="text-xl text-muted-foreground max-w-3xl mx-auto">
            Built for the most security-conscious organizations with enterprise-grade 
            controls, complete audit trails, and regulatory compliance frameworks.
          </p>
        </motion.div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 mb-16">
          {securityFeatures.map((feature, index) => (
            <motion.div
              key={index}
              initial={{ opacity: 0, x: index % 2 === 0 ? -20 : 20 }}
              whileInView={{ opacity: 1, x: 0 }}
              transition={{ duration: 0.6, delay: index * 0.1 }}
              viewport={{ once: true }}
            >
              <Card className="p-8 h-full bg-card/60 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300 group">
                <div className="flex items-start gap-4 mb-6">
                  <div className="w-12 h-12 rounded-xl bg-tech-accent/10 flex items-center justify-center group-hover:scale-110 transition-transform duration-300">
                    <feature.icon className="w-6 h-6 text-tech-accent" />
                  </div>
                  <div>
                    <h3 className="text-xl font-bold mb-2 group-hover:text-tech-accent transition-colors">
                      {feature.title}
                    </h3>
                    <p className="text-muted-foreground text-sm">
                      {feature.description}
                    </p>
                  </div>
                </div>
                
                <div className="space-y-3">
                  {feature.items.map((item, itemIndex) => (
                    <div key={itemIndex} className="flex items-center gap-3">
                      <CheckCircle className="w-4 h-4 text-tech-accent flex-shrink-0" />
                      <span className="text-sm text-foreground">{item}</span>
                    </div>
                  ))}
                </div>
              </Card>
            </motion.div>
          ))}
        </div>

        {/* Compliance Standards */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8, delay: 0.4 }}
          viewport={{ once: true }}
          className="text-center"
        >
          <h3 className="text-2xl font-bold mb-8">
            Compliance & Standards
          </h3>
          <div className="flex flex-wrap justify-center gap-4">
            {complianceStandards.map((standard, index) => (
              <Badge 
                key={index}
                variant="outline" 
                className="px-4 py-2 text-sm border-tech-accent/30 text-tech-accent hover:bg-tech-accent/10 transition-colors"
              >
                <Shield className="w-4 h-4 mr-2" />
                {standard}
              </Badge>
            ))}
          </div>
        </motion.div>

        {/* Trust indicators */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8, delay: 0.6 }}
          viewport={{ once: true }}
          className="mt-16 grid grid-cols-1 md:grid-cols-3 gap-8"
        >
          {[
            { icon: Lock, title: "Zero Trust", desc: "Architecture" },
            { icon: Eye, title: "100%", desc: "Audit Coverage" },
            { icon: Zap, title: "<5s", desc: "Emergency Stop" }
          ].map((item, index) => (
            <Card key={index} className="p-6 text-center bg-card/40 backdrop-blur border-border/30">
              <item.icon className="w-8 h-8 text-tech-accent mx-auto mb-3" />
              <div className="text-xl font-bold gradient-text">{item.title}</div>
              <div className="text-sm text-muted-foreground">{item.desc}</div>
            </Card>
          ))}
        </motion.div>
      </div>
    </section>
  )
}