import rawModel from '../../threat-model/tuf-threat-model.json'
import { validateThreatModel } from './validate'

export const threatModel = validateThreatModel(rawModel)
