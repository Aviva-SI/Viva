"use client"

import { motion } from "framer-motion"
import { Card } from "@/components/ui/card"
import { 
  Shield, 
  Brain, 
  Zap, 
  Target, 
  Layers, 
  Activity,
  Lock,
  RefreshCw,
  Eye,
  AlertTriangle,
  Bot,
  Network
} from "lucide-react"

export function FeaturesSection() {
  const features = [
    {
      icon: Brain,
      title: "Autonomous Intelligence",
      description: "Super-intelligent agents that learn, adapt, and evolve continuously to stay ahead of emerging threats.",
      color: "tech-accent"
    },
    {
      icon: Shield,
      title: "Multi-Surface Protection",
      description: "Comprehensive defense across web, APIs, mobile apps, and LLM endpoints with unified threat correlation.",
      color: "cyber-glow"
    },
    {
      icon: Zap,
      title: "Real-time Mitigation",
      description: "Automated threat response and mitigation with sub-5 minute deployment and instant rollback capabilities.",
      color: "neural-network"
    },
    {
      icon: Target,
      title: "Precision Targeting",
      description: "Advanced attack simulation with >90% detection accuracy and <5% false positive rate.",
      color: "tech-accent"
    },
    {
      icon: RefreshCw,
      title: "Recursive Learning",
      description: "Self-improving defense algorithms that get stronger with each attack simulation and real threat encounter.",
      color: "cyber-glow"
    },
    {
      icon: Network,
      title: "Global Threat Intel",
      description: "Continuous ingestion from CVE/NVD, MITRE ATT&CK, OWASP, and other authoritative threat intelligence sources.",
      color: "neural-network"
    }
  ]

  const containerVariants = {
    hidden: { opacity: 0 },
    visible: {
      opacity: 1,
      transition: {
        staggerChildren: 0.1
      }
    }
  }

  const itemVariants = {
    hidden: { opacity: 0, y: 20 },
    visible: {
      opacity: 1,
      y: 0,
      transition: {
        duration: 0.6
      }
    }
  }

  return (
    <section id="features" className="py-24 relative">
      <div className="container mx-auto px-6">
        <motion.div
          initial={{ opacity: 0, y: 30 }}
          whileInView={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.8 }}
          viewport={{ once: true }}
          className="text-center mb-16"
        >
          <h2 className="text-4xl md:text-5xl font-bold mb-6">
            <span className="gradient-text">Next-Generation</span> Security Features
          </h2>
          <p className="text-xl text-muted-foreground max-w-3xl mx-auto">
            Powered by super-intelligent agents and continuous learning algorithms, 
            Viva delivers unmatched protection against autonomous cyber attacks.
          </p>
        </motion.div>

        <motion.div
          variants={containerVariants}
          initial="hidden"
          whileInView="visible"
          viewport={{ once: true }}
          className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-8"
        >
          {features.map((feature, index) => (
            <motion.div key={index} variants={itemVariants}>
              <Card className="p-8 h-full bg-card/50 backdrop-blur border-border/50 hover:border-tech-accent/50 transition-all duration-300 group hover:scale-105">
                <div className="mb-6">
                  <div className={`w-16 h-16 rounded-2xl bg-${feature.color}/10 flex items-center justify-center mb-4 group-hover:scale-110 transition-transform duration-300`}>
                    <feature.icon className={`w-8 h-8 text-${feature.color}`} />
                  </div>
                  <h3 className="text-xl font-bold mb-3 group-hover:text-tech-accent transition-colors">
                    {feature.title}
                  </h3>
                  <p className="text-muted-foreground leading-relaxed">
                    {feature.description}
                  </p>
                </div>
              </Card>
            </motion.div>
          ))}
        </motion.div>
      </div>
    </section>
  )
}